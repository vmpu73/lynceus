"""모델 팩 · 음성 팩 업로드의 디스크 쓰기 오류(1.0.0.1).

업로드는 조각마다 디스크(모델 폴더)에 쓴다. 쓰기가 OSError(EIO 입출력 오류, ENOSPC 공간 부족, EROFS 읽기 전용 등)로 실패하면
일부만 받은 파일(upload.part · extract.part)을 지우고, 사용자에게는 원인과 할 일을 문장으로 돌려준다
(예전: '[Errno 5] Input/output error'만 HTTP 502). 문장은 static/ko.js(tools/i18n/ko_ov.json)에서 번역된다.
- 공간 부족(ENOSPC · EDQUOT): HTTP 507, 공간 확보 안내
- 그 밖(EIO · EROFS 등): HTTP 500, VM 디스크 · 데이터스토어 확인 안내
- 일부만 받은 파일을 지우지 못하면(디스크 장애) 그렇게 말한다: 다음에 Lynceus가 시작할 때 지운다(Runtime.__init__)"""
import errno, os

SPACE = (errno.ENOSPC, getattr(errno, 'EDQUOT', 122))
PARTS = ('upload.part', 'extract.part')

MSG = {
    ('model', 'io'): 'The model file could not be written to the disk (input/output error). Check the VM disk and the datastore, then upload again.',
    ('model', 'space'): 'The model file could not be written to the disk (not enough disk space). Free up space in Administration › Storage & Retention or add disk, then upload again.',
    ('voice', 'io'): 'The voice model file could not be written to the disk (input/output error). Check the VM disk and the datastore, then upload again.',
    ('voice', 'space'): 'The voice model file could not be written to the disk (not enough disk space). Free up space in Administration › Storage & Retention or add disk, then upload again.',
}
CLEANED = 'The partly received file was deleted.'
LEFT = 'The partly received file could not be deleted; Lynceus deletes it when it starts again.'


class PackDiskError(Exception):
    """사용자에게 보일 문장(str)과 HTTP 상태(status) · 원래 errno"""
    def __init__(self, msg, status, err):
        super().__init__(msg); self.status = status; self.errno_ = err


def find(e):
    """예외(또는 그 원인 사슬) 안의 OSError. 디스크 쓰기 오류가 아니면(파일 형식 · 크기 등 ValueError) None"""
    seen = 0
    while e is not None and seen < 5:
        if isinstance(e, OSError) and not isinstance(e, (ConnectionError, TimeoutError)) and e.errno is not None: return e
        e = e.__cause__ or e.__context__; seen += 1
    return None


def cleanup(d):
    """일부만 받은 파일을 지운다. 모두 지웠으면 True"""
    ok = True
    for n in PARTS:
        p = os.path.join(d, n)
        try: os.unlink(p)
        except FileNotFoundError: pass
        except OSError: ok = False
        if os.path.lexists(p): ok = False
    return ok


def convert(e, d, kind):
    """OSError → PackDiskError(부분 파일 정리 뒤). kind: model | voice"""
    oe = find(e)
    if oe is None: return None
    space = oe.errno in SPACE
    msg = MSG[(kind, 'space' if space else 'io')] + ' ' + (CLEANED if cleanup(d) else LEFT)
    return PackDiskError(msg, 507 if space else 500, oe.errno)
