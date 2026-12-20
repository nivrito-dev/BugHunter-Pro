"""Report trash: delete-all moves to trash, recoverable for 3 days."""
import os, shutil, time
TRASH = os.path.join("reports", ".trash")
KEEP_SECONDS = 3 * 24 * 3600

def purge_old(now=None):
    now = now or time.time(); gone = 0
    if not os.path.isdir(TRASH): return 0
    for name in os.listdir(TRASH):
        p = os.path.join(TRASH, name)
        try: deleted_at = int(name.split("_")[0])
        except ValueError: continue
        if now - deleted_at > KEEP_SECONDS:
            shutil.rmtree(p, ignore_errors=True); gone += 1
    return gone

def trash_batches():
    if not os.path.isdir(TRASH): return []
    return sorted(os.path.join(TRASH, n) for n in os.listdir(TRASH)
                  if os.path.isdir(os.path.join(TRASH, n)))

def delete_all(now=None):
    purge_old(now)
    files = [os.path.join("reports", n) for n in os.listdir("reports")
             if os.path.isfile(os.path.join("reports", n))] if os.path.isdir("reports") else []
    if not files: return 0, None
    batch = os.path.join(TRASH, str(int(now or time.time())) + "_batch")
    os.makedirs(batch, exist_ok=True)
    for f in files: shutil.move(f, os.path.join(batch, os.path.basename(f)))
    return len(files), batch

def recover(now=None):
    purge_old(now)
    batches = trash_batches()
    if not batches: return 0
    batch = batches[-1]; moved = 0
    os.makedirs("reports", exist_ok=True)
    for name in os.listdir(batch):
        dest = os.path.join("reports", name)
        if os.path.exists(dest):
            root, ext = os.path.splitext(name); dest = os.path.join("reports", root + "_recovered" + ext)
        shutil.move(os.path.join(batch, name), dest); moved += 1
    os.rmdir(batch)
    return moved

def days_left(now=None):
    batches = trash_batches()
    if not batches: return None
    deleted_at = int(os.path.basename(batches[-1]).split("_")[0])
    return max(0, round((KEEP_SECONDS - ((now or time.time()) - deleted_at)) / 86400, 1))
