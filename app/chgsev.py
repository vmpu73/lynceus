"""변경 및 알람 › vCenter 이벤트 심각도 분류. Home › 확인 필요(envmap.problems)도 이 분류 결과(sev)를 그대로 쓴다.

vc(k, s, m) → (sev, lv)
  k: 이벤트 종류(eventTypeId · 클래스 이름), s: vCenter 심각도(error · warning · info), m: 문장
  sev: bad(심각) · warn(주의) · ok(정상 복귀) · info,  lv: CHG_LV 척도(critical · high · medium · low)
"""
import re

# VM 게스트 운영 이벤트(VMware Tools 게스트 작업: 파일 · 프로세스 · 인증). 게스트 안의 작업이 실패한 것이며 인프라(호스트 · 네트워크 · 저장소) 장애가 아니다.
# 예: com.vmware.vc.guestOperations.GuestOperationAuthFailure "Guest operation authentication failed for operation … on Virtual machine …"
#    → 종류 이름에 'fail' 이 들어 있어 예전 규칙으로는 심각으로 잡혔다. 최대 주의(warn)로 둔다.
GUEST = re.compile(r'guestop(eration)?s?\b|guestoperation', re.I)


# 복구 · 해제 · 완료 이벤트 판정 순서(QA ACC-05, 재검 RCK-01):
#   1 명시 목록(RECOVER_IDS) — esx.problem 네임스페이스 안에 있지만 실제로는 복구를 알리는 ID
#   2 esx.clear.*            — ESX 가 문제 해제를 알리는 이벤트 묶음
#   3 끝맺음 규칙(RECOVER)   — ID 마지막 마디가 recovered · restored · cleared · completed … 로 끝날 때(뒤에 Event 가 붙어도).
#                             단 esx.problem.* 은 이 규칙을 쓰지 않고(1 의 목록만), 바로 앞에 un · not · non · no · in · failed 가 붙은
#                             부정형(diskunhealthy · VmNotRestored · HeartbeatDatastoreNotRestored · …NotCompletedEvent · unresolved)은 복구가 아니다.
#   예: com.vmware.vc.HA.VmcpStorageFailureCleared(해제) · com.vmware.vc.HA.ClusterFailoverActionCompletedEvent(완료) → ok
# esx.problem.* 안의 복구 이벤트는 ID 로만 인정한다(접미어 규칙 제외, QA RCK-01). vSphere 이벤트 목록의 실제 ID:
#   heartbeat.recovered = 'Successfully restored access to volume', permanentloss.deviceonline = PDL 장치가 다시 온라인,
#   io.latency.improved = 지연 개선, nfs.server.restored = NFS 서버 연결 복구
RECOVER_IDS = {'esx.problem.vmfs.heartbeat.recovered', 'esx.problem.scsi.device.state.permanentloss.deviceonline',
               'esx.problem.scsi.device.io.latency.improved', 'esx.problem.vmfs.nfs.server.restored'}      # "Successfully restored access to volume …"
RECOVER = re.compile(r'(recovered|restored|cleared|completed|exit|exited|deviceonline|online|improved|resolved|reconnected|healthy)(event)?$')
NEG = re.compile(r'(un|not|non|no|in|failed|fail)$')
# 바로 앞이 아니어도 ID 마지막 마디 어디에든 있으면 복구가 아니다(QA UX4-04): NotYetRestored · CannotBeRestored · PartiallyRestored ·
# UnableToReconnect · HostIsolationResponseCompleted(격리 대응 = VM 전원 끔 · 종료를 마쳤다는 뜻이지 복구가 아니다)
NEGANY = re.compile(r'not|cannot|unable|partial|yet|incomplete|isolat|unresolved|unhealthy')      # fail 은 넣지 않는다: StorageFailureCleared · FailoverActionCompleted 는 실제 복구
# 이중화가 줄어든 상태(경로 · 업링크 중복 감소)는 장애보다 한 단계 낮은 주의(warn)지만, 운영자가 반드시 확인해야 하므로 Home › 확인 필요에 남긴다(attention).
DEGRADED = re.compile(r'degraded(event)?$')


def recovery(k):
    """이벤트 종류 ID 가 복구 · 해제 · 완료를 알리는가(위 판정 순서)"""
    x = str(k or '').lower(); last = x.rsplit('.', 1)[-1]
    if x in RECOVER_IDS or x.startswith('esx.clear.'): return True
    if x.startswith('esx.problem.') or 'alarm' in x: return False
    m = RECOVER.search(last)
    return bool(m) and not NEG.search(last[:m.start()]) and not NEGANY.search(last[:m.start()])


# severity 가 없는 vSphere 기본 이벤트 클래스(Event 하위 클래스에는 severity 가 없고 EventEx 에만 있다)의 명시 분류(QA UX4-05).
# HA · 저장소 · 호스트 연결 장애가 '정보' 로 떨어져 Home 에서 빠지지 않게 한다. 키는 소문자 클래스 이름(eventTypeId 가 없을 때 쓰는 이름).
# 값: (심각도, 주의 표시). vCenter 가 EventManager.description.eventInfo 의 category 를 주면(vsphere.ecats) 이 표에 없는 클래스는 그 값을 쓴다.
CLASS_SEV = {
    'dashostisolatedevent': ('bad', 0), 'dasclusterisolatedevent': ('bad', 0), 'dasagentunavailableevent': ('bad', 0), 'dashostfailedevent': ('bad', 0),
    'vmdasbeingresetevent': ('bad', 0), 'vmdasbeingresetwithscreenshotevent': ('bad', 0), 'notenoughresourcestostartvmevent': ('bad', 0),
    'vmorphanedevent': ('bad', 0), 'datastoreremovedonhostevent': ('bad', 0), 'hostnotrespondingevent': ('bad', 0), 'hostcnxfailedevent': ('bad', 0),
    'vmmaxrestartcountreached': ('bad', 0), 'vmfailovertoactivevmevent': ('bad', 0), 'insufficientfailoverresourcesevent': ('bad', 0),
    'hostshutdownevent': ('warn', 1), 'hostisolationipnotpingableevent': ('warn', 1), 'dasagentfoundevent': ('ok', 0), 'dashostisolationresponseevent': ('warn', 1),
    'com.vmware.vc.ha.hostpartitionedfrommasterevent': ('warn', 1), 'com.vmware.vc.ha.heartbeatdatastorenotsufficient': ('warn', 1),
}


def attention(k):
    """주의(warn)라도 Home › 확인 필요에 올릴 이벤트: 이중화 감소(storage · network redundancy degraded)"""
    x = str(k or '').lower()
    return bool(DEGRADED.search(x)) or bool((CLASS_SEV.get(x) or (0, 0))[1])


def vc(k, s, m):
    x = str(k or '').lower(); s = str(s or '').lower(); m = str(m or '')
    if recovery(x): return 'ok', 'low'      # 복구는 problem · fail 규칙보다 먼저
    if x in CLASS_SEV:      # 명시 분류(severity 없는 기본 이벤트 클래스, QA UX4-05)
        sev = CLASS_SEV[x][0]; return sev, 'high' if sev == 'bad' else 'medium' if sev == 'warn' else 'low'
    sev = 'bad' if 'problem' in x or 'error' in s or 'lost' in x or 'disconnected' in x or 'fail' in x else 'warn' if 'alarm' in x or 'warning' in s else 'info'
    if sev == 'bad' and DEGRADED.search(x): sev = 'warn'
    if 'alarm' in x: sev = 'ok' if re.search(r'\bto (green|gray)\b', m, re.I) else 'bad' if re.search(r'\bto red\b', m, re.I) else 'warn'      # 알람 상태 변경은 바뀐 뒤 색으로 판정한다(Gray → Green은 정상 복귀)
    elif GUEST.search(x) and sev == 'bad': sev = 'warn'      # 게스트 운영 이벤트는 인프라 장애가 아니므로 주의까지만
    lv = ('critical' if sev == 'bad' else 'low' if sev == 'ok' else 'medium') if 'alarm' in x else 'high' if sev == 'bad' else 'medium' if sev == 'warn' else 'low'      # 척도는 CHG_LV 설명
    return sev, lv
