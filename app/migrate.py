"""Database schema command line for the updater (runs as user nts so that the database files keep their owner).
  python -I app/migrate.py status            current and target schema (JSON)
  python -I app/migrate.py up [--backup F]   back up to F (when steps are pending), then apply the pending steps
  python -I app/migrate.py down N            undo the steps above N with down() of this version (exit 3 = a step cannot be undone)
Database: $NT_DATA/app.db"""
import json, os, sqlite3, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import migrations as M


def main(a):
    path = os.path.join(os.environ.get('NT_DATA', '/var/lib/nsx-troubleshooter'), 'app.db')
    if not a or a[0] not in ('status', 'up', 'down'): print(__doc__); return 2
    if a[0] == 'status' and not os.path.exists(path): print(json.dumps({'current': 0, 'target': M.target(), 'db': False})); return 0
    db = sqlite3.connect(path, timeout=30)
    try:
        if a[0] == 'status': print(json.dumps({'current': M.current(db), 'target': M.target(), 'db': True, 'pending': ['%03d_%s' % (n, x) for n, x, _ in M.pending(db)]})); db.commit(); return 0
        if a[0] == 'up':
            if M.pending(db) and '--backup' in a: db.commit(); M.backup(path, a[a.index('--backup') + 1]); print('database backed up to', a[a.index('--backup') + 1])
            M.up(db); print(json.dumps({'current': M.current(db)})); return 0
        try: M.down(db, int(a[1])); print(json.dumps({'current': M.current(db)})); return 0
        except M.NoDown as e: print('cannot undo:', e); return 3
    finally: db.close()


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
