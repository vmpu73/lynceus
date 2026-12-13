"""Web terminal command audit (Administration › Settings › Terminal): what goes to the audit log as term.cmd.

Rebuilding a line from the keys the browser sends is not reliable: Tab completion, Ctrl-R history search, Ctrl-U / Ctrl-W /
Ctrl-K, Ctrl-A with insertion, Alt-. and cursor keys all change the line inside the device shell (QA security r1, SEC-02:
'rebo' + Tab ran 'reboot' but the audit said 'rebo'). The audit therefore takes the line from the device shell itself, just
before it runs, where the shell can report it:

- Edge root (bash): the shell starts with an rc file (bash_rc) that reads /etc/profile and the root profile like a login shell,
  then installs a DEBUG trap. Before the first command of every new history entry the trap writes the entry to the terminal as
  an OSC escape sequence  ESC ] 7701 ; <nonce> ; c ; <line> BEL  (nonce: random per session, so file contents shown on the
  screen cannot forge entries; the root user can read the nonce in the shell, so a reported line can be altered by root — every
  reported line that differs from the typed keys is recorded with the typed line next to it, QA recheck N-4). The shell's own history settings (HISTFILE, HISTCONTROL, HISTIGNORE, history on or off) are
  left as the device has them, and the hook definitions are made with history off, so ~/.bash_history gets nothing that the
  root user did not type (QA recheck N-1). A line the device keeps out of history (a leading space or a repeat with
  HISTCONTROL=ignoreboth, HISTIGNORE) makes no history entry, so the shell does not report it: it is recorded from the keys
  and marked key-input. The server strips these sequences from the screen and the session log (Scanner).
- ESX root (busybox sh): ESXi itself writes every interactive shell command to /var/run/log/shell.log as
  'shell[<pid>]: [<user>]: <command line>' before running it. The terminal prints the shell PID once (ESC ] 7701 ; nonce ; p ;
  <pid> BEL) and a second channel on the same SSH connection follows shell.log (tail, bounded by timeout, tagged VONE like the
  shell) and keeps only the lines of that PID.
- NSX CLI (Manager admin, Edge admin) is not a shell that can report lines: every line is recorded from the keys, marked
  rec=key-input ('Key input reconstruction (may be inaccurate)') with the editing keys that were used.

Pairing (Audit): each Enter is a pending line. A line reported by the shell is recorded as rec=shell-line and takes the oldest
pending line. A pending line that the shell does not report within WAIT seconds (input to a running program, an answer at a
prompt, a shell whose hook was removed by the user) is recorded from the keys and marked key-input. Lines typed at a password
prompt are never recorded (the existing screen check), also when the shell reports them.

A root user can always remove the hook in the shell (trap -, unset PROMPT_COMMAND); lines are then still recorded, marked as key
input. The full screen recording (term/*.log) stays the primary evidence."""
import re, secrets, shlex, threading, time

OSC = b'\x1b]7701;'
WAIT = {'edgeroot': 2.0, 'host': 6.0}      # ESXi shell.log goes through vmsyslogd: allow a few seconds
REC_SHELL, REC_KEYS = 'shell-line', 'key-input'
SHELL_LOG = re.compile(r'shell\[(\d+)\]:\s+\[([^\]]*)\]:\s?(.*)$')
ESX_LOGS = ('/var/run/log/shell.log', '/var/log/shell.log')


def nonce(): return secrets.token_hex(8)


def bash_rc(n):
    """rc file for the Edge root shell (bash): login-shell start files, then the DEBUG-trap hook. n: session nonce (hex)"""
    assert re.fullmatch(r'[0-9a-f]{8,32}', n)
    return r'''[ -r /etc/profile ] && . /etc/profile
if [ -r ~/.bash_profile ]; then . ~/.bash_profile; elif [ -r ~/.bash_login ]; then . ~/.bash_login; elif [ -r ~/.profile ]; then . ~/.profile; fi
unset LYN_RC; if [[ -o history ]]; then set +o history; __lyn_ho=1; else __lyn_ho=; fi
__lyn_n() { local l; l=$(HISTTIMEFORMAT= builtin history 1); [[ $l =~ ^[[:space:]]*([0-9]+)[*]?[[:space:]]+(.*)$ ]] || return 1; __lyn_k=${BASH_REMATCH[1]}; __lyn_c=${BASH_REMATCH[2]}; }
__lyn_arm() { __lyn_n && __lyn_h=$__lyn_k; __lyn_a=1; }
__lyn_t() { [ "$__lyn_a" = 1 ] || return 0; __lyn_n || return 0; [ "$__lyn_k" = "$__lyn_h" ] && return 0; __lyn_a=0; __lyn_h=$__lyn_k; local c=${__lyn_c//$'\e'/^[}; c=${c//$'\a'/^G}; builtin printf '\033]7701;NONCE;c;%s\007' "$c" > /dev/tty 2>/dev/null; }
__lyn_a=0; PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND; }__lyn_arm"
trap '__lyn_t' DEBUG
builtin printf '\033]7701;NONCE;r;bash\007' > /dev/tty 2>/dev/null
[ -n "$__lyn_ho" ] && set -o history; unset __lyn_ho
'''.replace('NONCE', n)


def edge_cmd(tag, tmax, tmout, n):
    """exec command of the Edge root terminal: bash with bash_rc (procedure substitution needs bash: run inside bash -c)"""
    return ("export VONE=%s; exec timeout %d env TMOUT=%d LYN_RC=%s bash -c 'exec bash --rcfile <(printf \"%%s\\n\" \"$LYN_RC\") -i'"
            % (tag, tmax, tmout, shlex.quote(bash_rc(n))))


def esx_cmd(tag, tmax, tmout, n):
    """exec command of the ESX root terminal. The outer sh carries ': VONE-<tag>' in its command line and stays as the parent
    (no exec on it: exec replaced the command line and jobs.left could not find the terminal, QA OPS-04; the child runs inside
    '{ …; }; exit $?' because busybox ash and dash exec the last simple command of 'sh -c' by themselves, QA OPS9-N1). The child sh prints
    its own PID and then execs the interactive sh, so the PID stays the same through timeout and env (busybox timeout runs the
    command in its own process) and matches 'shell[<pid>]' in shell.log for the audit. Bounded by timeout and TMOUT as before.
    timeout sends KILL (QA OPS11-N5): an interactive shell ignores TERM, so the default signal never ended it. '-t N -s SIG' is
    the busybox form ESX 8.0.3 accepted in testing (tests/qa/tools_fx/host-pktcap-drop-0.txt: timeout -t 3 -s INT). Background
    jobs left by the killed shell are found by the group id the server records (jobs.group, QA OPS11-N2)."""
    assert re.fullmatch(r'[0-9a-f]{8,32}', n)
    return (": VONE-%s; { timeout -t %d -s KILL env TMOUT=%d sh -c 'printf \"\\033]7701;%s;p;%%s\\007\" $$; exec sh -il'; }; exit $?"
            % (tag, tmax, tmout, n))      # { …; }; exit $?: ash · dash exec the last simple command of 'sh -c' (QA OPS9-N1), same form as jobs.py


def esx_tail_cmd(tag, tmax):
    """second channel: follow ESXi shell.log. tail -F or -f is chosen once before it starts (a 1 s probe: busybox without -F
    exits at once with an error), then exactly one tail runs, bounded by timeout (QA recheck N-10: a chain of 'a || b || c'
    could start the next tail for another tmax when the first one was ended by timeout)"""
    a, b = ESX_LOGS
    return (": VONE-%s; f=%s; [ -e \"$f\" ] || f=%s; o=-F; timeout -t 1 tail -n 0 -F \"$f\" >/dev/null 2>&1 </dev/null; [ $? -eq 1 ] && o=-f; "
            "{ timeout -t %d tail -n 0 $o \"$f\" 2>/dev/null; }; exit $?" % (tag, a, b, tmax))      # no exec, and not the last simple command (ash · dash exec it): the VONE command line stays as the parent (QA OPS-04, OPS9-N1)

class Scanner:
    """Removes the hook's OSC sequences of this session from the terminal output and returns them as events.
    feed(bytes) -> (bytes for the screen and the session log, [(kind, text)]). kind: c (command line), p (shell PID), r (hook ready)"""
    MAX = 64 << 10

    def __init__(self, n):
        self.pre = OSC + n.encode() + b';'; self.carry = b''

    def feed(self, d):
        d = self.carry + d; self.carry = b''; out = bytearray(); ev = []; i = 0
        while True:
            j = d.find(self.pre, i)
            if j < 0:
                k = self._partial(d, i)      # the start of a sequence split across two reads
                out += d[i:k]; self.carry = d[k:]; break
            out += d[i:j]; e = d.find(b'\x07', j)
            if e < 0:
                if len(d) - j > self.MAX: out += d[j:]; break      # never terminated: give it to the screen
                self.carry = d[j:]; break
            body = d[j + len(self.pre):e]; i = e + 1
            kind, _, val = body.partition(b';')
            if kind in (b'c', b'p', b'r'):
                ev.append((kind.decode(), val.decode('utf-8', 'replace').replace('\r\n', '\n').replace('\r', '')))
        return bytes(out), ev

    def _partial(self, d, i):
        for k in range(max(i, len(d) - len(self.pre) + 1), len(d)):
            if self.pre.startswith(d[k:]): return k
        return len(d)


EDIT_KEYS = {'\t': 'Tab', '\x12': 'Ctrl-R', '\x13': 'Ctrl-S', '\x15': 'Ctrl-U', '\x17': 'Ctrl-W', '\x0b': 'Ctrl-K', '\x01': 'Ctrl-A', '\x05': 'Ctrl-E',
             '\x19': 'Ctrl-Y', '\x14': 'Ctrl-T', '\x02': 'Ctrl-B', '\x06': 'Ctrl-F', '\x04': 'Ctrl-D', '\x0f': 'Ctrl-O', '\x10': 'Ctrl-P', '\x0e': 'Ctrl-N'}


class Keys:
    """Line rebuilt from the keys (only a fallback). feed(text) -> [(line, flags)] for every Enter; flags: editing keys used"""
    def __init__(self): self.line = ''; self.flags = []

    def feed(self, d):
        out = []
        if re.search(r'\x1b\[[AB]|\x1bO[AB]', d): self._f('history (Up/Down)')
        if re.search(r'\x1b\[[CDHF]|\x1bO[CDHF]|\x1b\[[1-4]~|\x1b\[[0-9;]+[CD]', d): self._f('cursor keys')
        if re.search(r'\x1b[^\[O]', d.replace('\x1b[200~', '').replace('\x1b[201~', '')): self._f('Alt key')
        d = re.sub(r'\x1b\[20[01]~|\x1b\[[0-9;?]*[ -/]*[@-~]|\x1bO.|\x1b.', '', d)      # 붙여넣기 표시 · 커서 키는 빼고 글자는 기록한다
        for z in d:
            if z in '\r\n': out.append((self.line, self.flags)); self.line = ''; self.flags = []
            elif z in '\x7f\b': self.line = self.line[:-1]
            elif z == '\x03': self.line = ''; self.flags = []
            elif z in EDIT_KEYS: self._f(EDIT_KEYS[z])
            elif z >= ' ': self.line += z
        return out

    def _f(self, k):
        if k not in self.flags: self.flags.append(k)


class Audit:
    """Pairs Enter presses with the lines the shell reports. emit(cmd, rec, extra dict) writes one term.cmd entry.
    hooked: this login has a shell that can report lines (Edge root, ESX root); otherwise every line is recorded from the keys"""
    HIDDEN = '[hidden: typed at a password prompt]'

    def __init__(self, emit, hooked, wait=2.0, now=time.time):
        self.emit, self.hooked, self.wait, self.now = emit, hooked, wait, now
        self.pend = []; self.lock = threading.Lock(); self.n_shell = self.n_keys = 0; self.ready = False

    def enter(self, line, flags, pw):
        """Enter pressed. line/flags from Keys, pw: the screen shows a password prompt"""
        if not self.hooked:
            self._keys(line, flags, pw); return
        with self.lock: self.pend.append({'t': self.now(), 'line': line, 'flags': list(flags), 'pw': pw})

    def shell(self, cmd):
        """A line reported by the shell (executed now). It takes the first pending line with the same text; pending lines before
        that one were not reported (kept out of history by the device, or input to a program) and are recorded from the keys.
        With no same-text line (Tab, Ctrl-R and other editing) it takes the oldest pending line"""
        c0, skip = cmd.strip(), []
        with self.lock:
            i = next((k for k, q in enumerate(self.pend) if q['line'].strip() == c0), 0) if c0 else 0
            skip, self.pend = self.pend[:i], self.pend[i:]
            p = self.pend.pop(0) if self.pend else None
        for q in skip: self._keys(q['line'], q['flags'], q['pw'], unreported=True)
        self.n_shell += 1
        if p and p['pw']:      # SEC2-N3: 셸이 실행 직전에 알려 준 줄은 암호가 아니라 명령이다(가짜 'password:' 프롬프트로 감사를 가리지 못하게).
            # 입력한 키(typed)는 남기지 않는다: 진짜 암호 입력이 짝지어진 경우에도 암호가 감사에 들어가지 않게
            self.emit(cmd[:2000], REC_SHELL, {'why': 'typed after a screen line that looked like a password prompt; the shell reported it as a command (typed keys not recorded)'}); return
        x = {}      # 셸 보고는 root가 바꿀 수 있다: 입력한 키와 다르면 키 입력 재구성을 옆에 함께 남긴다
        if not p: x['why'] = 'reported by the shell without an Enter press'
        elif p['line'].strip() != c0:
            x['typed'] = p['line'][:500] if p['line'].strip() else '[line recalled or edited in the shell, see the session log]'
            if p['flags']: x['keys'] = p['flags']
        self.emit(cmd[:2000], REC_SHELL, x)

    def tick(self, flush=False):
        """Record pending lines that the shell did not report in time (flush: all of them, at the end of the session)"""
        now = self.now(); due = []
        with self.lock:
            while self.pend and (flush or now - self.pend[0]['t'] >= self.wait): due.append(self.pend.pop(0))
        for p in due: self._keys(p['line'], p['flags'], p['pw'], unreported=True)

    def _keys(self, line, flags, pw, unreported=False):
        if pw: self.emit(self.HIDDEN, REC_KEYS, {}); return
        if not line.strip() and 'history (Up/Down)' not in flags and 'Ctrl-R' not in flags: return
        self.n_keys += 1
        x = {'note': 'Key input reconstruction (may be inaccurate)'}
        if flags: x['keys'] = flags
        if unreported: x['why'] = 'not reported by the shell (input to a running program, a line the shell keeps out of history, or the shell hook was removed)'
        self.emit(line[:500] if line.strip() else '[line recalled or edited in the shell, see the session log]', REC_KEYS, x)

    def source(self):
        return REC_SHELL if self.hooked and self.ready else REC_KEYS
