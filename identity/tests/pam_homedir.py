#!/usr/bin/env python3
"""Try real Linux-PAM session/mkhomedir without sudo or changing system files.
Synthetic one-user NSS exists solely in process tree (/tmp), never system /etc.
Some distros intentionally scrub env in the mkhomedir helper; then report NOT
exercised (exit 77) instead of weakening that policy or creating real accounts.
"""
import argparse,ctypes as c,json,os,pathlib,pwd,subprocess,sys,tempfile
def child(d):
    import grp
    root=pathlib.Path(d)
    assert root.resolve()==root and root.parent==pathlib.Path(tempfile.gettempdir()).resolve()
    home=root/'member-home';user='labfixture_user'
    assert pwd.getpwnam(user).pw_dir==str(home)
    assert pwd.getpwnam(user).pw_uid==os.geteuid() and grp.getgrnam('labfixture_group').gr_gid==os.getegid()
    assert not home.exists()
    lib=c.CDLL('libpam.so.0')
    cb=c.CFUNCTYPE(c.c_int,c.c_int,c.c_void_p,c.c_void_p,c.c_void_p)
    f=cb(lambda n,msg,rep,arg:19)
    class Conv(c.Structure):_fields_=[('conv',cb),('data',c.c_void_p)]
    conv=Conv(f,None); handle=c.c_void_p()
    lib.pam_start_confdir.argtypes=[c.c_char_p,c.c_char_p,c.POINTER(Conv),c.c_char_p,c.POINTER(c.c_void_p)]
    rc=lib.pam_start_confdir(b'labfixture',user.encode(),c.byref(conv),str(root/'pam').encode(),c.byref(handle))
    if rc:raise RuntimeError('test-only PAM setup rc='+str(rc))
    lib.pam_open_session.argtypes=[c.c_void_p,c.c_int];lib.pam_close_session.argtypes=[c.c_void_p,c.c_int];lib.pam_end.argtypes=[c.c_void_p,c.c_int]
    rc=lib.pam_open_session(handle,0x8000)
    if rc:
        lib.pam_end(handle,rc); print(json.dumps({'tested':'real PAM module invocation','first_login_home':'not_exercised','pam_rc':rc,'reason':'unprivileged synthetic session was not permitted / helper cannot resolve process-local NSS'}));return 77
    assert lib.pam_close_session(handle,0x8000)==0
    assert home.is_dir() and (home.stat().st_mode&0o777)==0o700 and home.stat().st_uid==os.getuid() and home.stat().st_gid==os.getgid()
    assert (home/'welcome.txt').read_text()=='sample';(home/'welcome.txt').write_text('retained')
    assert lib.pam_open_session(handle,0x8000)==0 and lib.pam_close_session(handle,0x8000)==0
    assert (home/'welcome.txt').read_text()=='retained'
    lib.pam_end(handle,0);print(json.dumps({'tested':'real PAM module, synthetic NSS','first_login_home':'pass','uid_gid':'matched','private_mode':'0700','skeleton':'copied','repeat_login':'retained','interactive_ssh_session':'not_exercised'}));return 0
def main():
    if len(sys.argv)==3 and sys.argv[1]=='--child':return child(sys.argv[2])
    ap=argparse.ArgumentParser();ap.add_argument('--nss-wrapper',required=True);a=ap.parse_args()
    assert os.getuid()!=0
    with tempfile.TemporaryDirectory(prefix='lab-home-pam-') as dn:
        d=pathlib.Path(dn);(d/'pam').mkdir();(d/'skeleton').mkdir();(d/'skeleton/welcome.txt').write_text('sample')
        (d/'p').write_text(f'labfixture_user:x:{os.getuid()}:{os.getgid()}:synthetic user:{d}/member-home:/bin/sh\n')
        (d/'g').write_text(f'labfixture_group:x:{os.getgid()}:labfixture_user\n')
        (d/'pam/labfixture').write_text(f'session required pam_mkhomedir.so silent skel={d}/skeleton umask=0077\n')
        ev={**os.environ,'LD_PRELOAD':str(pathlib.Path(a.nss_wrapper).resolve(strict=True)),'NSS_WRAPPER_PASSWD':str(d/'p'),'NSS_WRAPPER_GROUP':str(d/'g')}
        return subprocess.run([sys.executable,'-I',__file__,'--child',str(d)],env=ev,timeout=8).returncode
if __name__=='__main__':sys.exit(main())
