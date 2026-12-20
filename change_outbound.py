#!/usr/bin/env python3
"""Root maintenance worker shared by SSH and a limited asynchronous panel RPC."""
import argparse
from contextlib import contextmanager
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

from admin import Manager
from network_transaction import OutboundTransaction
from preflight import check
from config import write

JOB_NAME = 'outbound-job.json'


def job_status(manager, identifier):
    identifier = str(uuid.UUID(identifier))
    path = manager.state / JOB_NAME
    if not path.exists():
        raise ValueError('IP operation not found.')
    from admin import load
    job = load(path)
    if job['id'] != identifier:
        raise ValueError('IP operation not found.')
    return job


def finish_job(manager, identifier, status, message):
    job = job_status(manager, identifier)
    job.update(status=status, message=message)
    write(manager.state / JOB_NAME, job)


def queue_change(manager, outbound, identifier):
    from admin import load
    identifier = str(uuid.UUID(identifier))
    outbound = public_ipv4(outbound)
    settings = load(manager.state / 'settings.json')
    if outbound in (settings['inbound_ip'], settings['outbound_ip']):
        raise ValueError('New outgoing IP must differ from both current addresses.')
    existing = manager.state / JOB_NAME
    if existing.exists() and load(existing).get('status') == 'pending':
        raise ValueError('An outgoing-IP operation is already running; inspect its service log.')
    installed = Path('/opt/vless-optimized/change_outbound.py')
    recovery = Path('/etc/systemd/system/vless-outbound-recover.service')
    if not installed.is_file() or not recovery.is_file():
        raise ValueError('Update this server from the feature branch once before using IP migration.')
    manager.runner(['systemctl', 'is-enabled', '--quiet', 'vless-outbound-recover.service'], check=True, timeout=10)
    write(existing, dict(id=identifier, outbound=outbound, status='pending',
        message='Проверяем новый адрес. VPN может кратко переподключиться…'))
    try:
        manager.runner(['systemd-run', '--unit=vless-outbound-change', '--no-block', '--collect',
            '--property=Type=oneshot', '--property=TimeoutStartSec=240', '--property=TimeoutStopSec=90',
            '--property=UMask=0077', '--property=StandardOutput=journal',
            '--property=ExecStopPost=/usr/bin/python3 /opt/vless-optimized/change_outbound.py --recover --job=' + identifier,
            '/usr/bin/python3', str(installed), '--worker', '--outbound', outbound, '--job', identifier],
            check=True, capture_output=True, timeout=10)
    except Exception:
        finish_job(manager, identifier, 'error', 'Не удалось запустить операцию. Настройки не изменены.')
        raise
    return dict(ok=True, id=identifier)


@contextmanager
def maintenance_lock(wait=False):
    import fcntl
    directory = Path('/run/vless-optimized-lock')
    directory.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(directory / 'install.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise RuntimeError('Another update or key/IP operation is running; retry later.')
        yield


def public_ipv4(value):
    value = str(ipaddress.IPv4Address(value))
    if not ipaddress.IPv4Address(value).is_global:
        raise ValueError('New source must be a public IPv4 assigned by your provider.')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--outbound', type=public_ipv4)
    parser.add_argument('--job', type=lambda v: str(uuid.UUID(v)), help=argparse.SUPPRESS)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    modes.add_argument('--recover', action='store_true', help='Restore an interrupted operation')
    modes.add_argument('--boot-recover', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.name != 'posix' or os.geteuid() != 0:
        parser.error('Run as root on the managed systemd VPS.')
    if args.recover or args.boot_recover or args.worker:
        if args.recover and not args.job and not any(Path('/var/lib/vless-optimized', name).exists() for name in ('pending-outbound.json', JOB_NAME)):
            return
        with maintenance_lock(wait=True):
            manager = Manager()
            transaction = OutboundTransaction(manager)
            if args.recover or args.boot_recover:
                if transaction.recover(restart=not args.boot_recover):
                    print('Interrupted outgoing-IP change rolled back.', flush=True)
                path = manager.state / JOB_NAME
                if path.exists():
                    from admin import load
                    job = load(path)
                    if job['status'] == 'pending' and (not args.job or args.job == job['id']):
                        changed = load(manager.state / 'settings.json')['outbound_ip'] == job['outbound']
                        finish_job(manager, job['id'], 'success' if changed else 'error',
                            'Смена IP завершена. Ключи и статистика сохранены.' if changed else
                            'Операция прервана. Сохранённые сетевые настройки восстановлены; проверьте журнал службы.')
                if args.boot_recover:
                    manager.recover_clients(restart=False)
                    # A required boot unit must not reacquire this lock on later
                    # key/IP restarts while the caller already holds it.
                    write('/run/vless-optimized-lock/outbound-recovered', 'ready\n')
                return
            if not args.outbound:
                parser.error('--outbound required')
            base = Path(__file__).resolve().parent
            def probe():
                subprocess.run(['/usr/bin/python3', str(base / 'probe.py'), '--xray', '/usr/local/bin/xray',
                    '--settings', str(manager.state / 'settings.json'), '--credentials',
                    str(manager.state / 'credentials.json')], check=True, timeout=100)
            try:
                backup = transaction.change(args.outbound, check, probe)
            except Exception:
                if args.job:
                    finish_job(manager, args.job, 'error',
                        'Смена IP не завершена. Выполнен откат; при ошибке восстановления журнал сохранён. Проверьте журнал службы.')
                raise
            if args.job:
                finish_job(manager, args.job, 'success', f'Исходящий IP изменён на {args.outbound}. Ключи и статистика сохранены.')
            print(f'Outgoing IPv4 changed to {args.outbound}. Keys and stored statistics preserved. Backup: {backup}', flush=True)
        return
    if not args.outbound:
        with open('/dev/tty', 'r') as terminal:
            print('New outgoing public IPv4 (already assigned to this server): ', end='', flush=True)
            args.outbound = public_ipv4(terminal.readline().strip())
    print('Existing connections will briefly reconnect. Migration continues if SSH disconnects.\n'
          'Progress: journalctl -fu vless-outbound-change.service', flush=True)
    manager = Manager()
    with maintenance_lock():
        manager.recover()
        identifier = str(uuid.uuid4())
        queue_change(manager, args.outbound, identifier)
    for _ in range(330):
        job = job_status(manager, identifier)
        if job['status'] != 'pending':
            print(job['message'], flush=True)
            subprocess.run(['journalctl', '-u', 'vless-outbound-change.service', '-n', '30', '--no-pager'])
            if job['status'] != 'success':
                raise RuntimeError('IP change failed; inspect the service log.')
            return
        time.sleep(1)
    raise RuntimeError('Result not yet confirmed. Inspect journalctl -u vless-outbound-change before retrying.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
