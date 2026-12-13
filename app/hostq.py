"""같은 ESX 호스트에 보내는 스토리지 조회(localcli storage …)를 한 번에 하나만 보낸다(single-flight).

APD · 접근할 수 없는 NFS 가 있는 호스트에서는 localcli storage 명령이 수십 초 걸리거나 I/O 대기로 끝나지 않을 수 있다.
그 호스트가 바로 진단 대상이므로, 앞 명령이 아직 돌고 있으면 다음 명령을 보내지 않고, 시간 초과로 끝난 명령이 있으면
그 호스트에는 BACKOFF 초 동안 다시 보내지 않는다. 스토리지 탭(esxperf.storage)과 장비 디스크 보호(fsguard)가 같은 자리를 쓴다.
"""
import threading, time

_L = threading.Lock()
BUSY, SLOW = {}, {}
BACKOFF = 300


class Busy(RuntimeError):
    pass


def _timeout(e):
    m = (str(e) or type(e).__name__).lower()
    return isinstance(e, TimeoutError) or 'timed out' in m or 'timeout' in m


class slot:
    """with slot(ip, 'stor', '누가'): ... — 같은 (ip, 무리)에 이미 명령이 돌고 있으면 Busy"""
    def __init__(self, ip, group, who):
        self.k, self.who = (ip, group), who

    def __enter__(self):
        with _L:
            b = BUSY.get(self.k)
            if b: raise Busy('%s is still running on this host (started %d s ago)' % (b[0], time.time() - b[1]))
            BUSY[self.k] = (self.who, time.time())
        return self

    def __exit__(self, et, e, tb):
        with _L:
            BUSY.pop(self.k, None)
            if e is not None and _timeout(e): SLOW[self.k] = time.time()
            elif e is None: SLOW.pop(self.k, None)
        return False


def backoff(ip, group):
    """시간 초과 뒤 기다리는 중이면 남은 초, 아니면 0"""
    t = SLOW.get((ip, group))
    return max(0, int(BACKOFF - (time.time() - t))) if t else 0


def busy(ip, group):
    return BUSY.get((ip, group))
