#!/usr/bin/env python3
"""Exercise the actual installed shell adapter with pseudo-terminal FDs and with pipes."""
import errno
import os
from pathlib import Path
import pty
import subprocess

hook = str(Path(__file__).resolve().parents[1] / 'host/moepam-tty.sh')
base = dict(PATH='/bin:/usr/bin', HOME='/tmp', PS1='', TERM='dumb', SSH_TTY='/dev/pts/test',
            MOEPAM_AUTH='502:reply:-:21', MOEPAM_ACCOUNT='reply:-:-:7', MOEPAM_SESSION='ready')

def check(shell, changes, terminal=True, interactive=True):
    cmd = [shell, '-ic' if interactive else '-c', '. "$1"', 'fixture', hook]
    env = {**base, **changes}
    if not terminal:
        p = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True)
        return p.stdout
    child, fd=pty.fork()
    if not child:
        os.execve(shell,cmd,env)
    output=b''
    try:
        while True:
            try:
                chunk=os.read(fd,4096)
            except OSError as exc:
                if exc.errno == errno.EIO: break
                raise
            if not chunk: break
            output+=chunk
    finally:
        os.close(fd)
        _,status=os.waitpid(child,0)
        assert os.waitstatus_to_exitcode(status)==0
    return output.replace(b'\r\n',b'\n')

for shell in ('/bin/sh','/bin/bash'):
    if not Path(shell).exists(): continue
    expected=('[MoePAM] authentication: primary 502; trying backup 1\n'
              '[MoePAM] authentication: OK (backup1, 21 ms)\n'
              '[MoePAM] authorization: OK (primary, 7 ms)\n'
              '[MoePAM] session: home setup passed; shell ready\n').encode()
    assert check(shell,{})==expected
    assert check(shell,{},interactive=False)==b''
    assert check(shell,{},terminal=False)==b''
    assert check(shell,{'SSH_TTY':''})==b''
    assert check(shell,{'MOEPAM_SESSION':''})==b''
    assert check(shell,{'MOEPAM_AUTH':''})==expected[expected.index(b'[MoePAM] authorization'):]
    assert b'backup 1 timeout; trying backup 2' in check(shell,{'MOEPAM_ACCOUNT':'503:timeout:reply:1888'})
    for bad in ('502:reply:-:x','reply:-:-:1234567','reply:-:-:\x1b[2J',
                '500:reply:-:0','reply:reply:-:0','reply:-:2','502:-:-:3'):
        assert check(shell,{'MOEPAM_ACCOUNT':bad})==b''
print('PASS real PTY and non-TTY, sh and bash: primary/secondary, key-only, opt-out, forced-PTY exec, reject malformed fields')
