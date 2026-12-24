#define _GNU_SOURCE
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <unistd.h>

#define CLIENT "/usr/local/libexec/lab-ssh-oidc.py"

/* This optional check can only deny a request. The normal authentication
   and account policies still run when the local guard is unavailable. */
static int blocked(const char *ip, int interactive) {
    struct sockaddr_un sa = {.sun_family=AF_UNIX, .sun_path="/run/lab-ssh-guard/auth.sock"};
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    struct timeval timeout = {.tv_usec=200000};
    char msg[128], result = 0;
    int n = snprintf(msg, sizeof msg, "%c %ld %s", interactive ? 'k' : 'p', (long)getppid(), ip);
    if (n > 0 && (size_t)n < sizeof msg &&
        !setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof timeout) &&
        !setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout) &&
        !connect(fd,(struct sockaddr *)&sa,sizeof sa) &&
        send(fd,msg,n,MSG_NOSIGNAL)==n) {
        if (recv(fd,&result,1,0)!=1) result=0;
    }
    close(fd);
    return result=='B' || result=='R';
}

static int converse(pam_handle_t *pamh, FILE *io) {
    char line[512], display[8192] = {0}, *reply = NULL;
    size_t used = 0;
    for (int i = 0; i < 64 && fgets(line, sizeof line, io); i++) {
        char *end = strchr(line, '\n');
        if (!end) return 0;
        *end = 0;
        if (!strncmp(line, "https://", 8)) {
            int result = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &reply,
                "\n%s%s\n\n  [Enter] 等待登录完成    [Ctrl+C] 取消连接    请勿输入密码\n  > ", display, line);
            int proceed = result == PAM_SUCCESS && reply && !*reply;
            if (reply) {
                explicit_bzero(reply, strlen(reply));
                free(reply);
            }
            return proceed && send(fileno(io), "\n", 1, MSG_NOSIGNAL) == 1;
        }
        size_t n = end - line;
        if (used + n + 2 > sizeof display) return 0;
        memcpy(display + used, line, n);
        used += n;
        display[used++] = '\n';
    }
    return 0;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    const void *conv, *service, *remote;
    const char *user;
    if (pam_get_item(pamh, PAM_SERVICE, &service) || !service || strcmp(service, "sshd") ||
        pam_get_item(pamh, PAM_CONV, &conv) || !conv) return PAM_AUTH_ERR;
    /* OpenSSH's password conversation has no context. The interactive
       conversation runs with a per-request pam_ctxt in the PAM child. */
    int interactive = ((const struct pam_conv *)conv)->appdata_ptr != NULL;
    if (pam_get_item(pamh, PAM_RHOST, &remote) || !remote) return PAM_AUTH_ERR;
    if (blocked(remote, interactive)) return PAM_AUTH_ERR;
    if (!interactive) return PAM_IGNORE;
    if (pam_get_user(pamh, &user, NULL) || !user || !*user) return PAM_AUTH_ERR;

    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fd)) return PAM_AUTH_ERR;
    pid_t parent = getpid(), pid = fork();
    if (pid == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
            dup2(fd[1], STDIN_FILENO) < 0 || dup2(fd[1], STDOUT_FILENO) < 0) _exit(1);
        close(fd[0]);
        close(fd[1]);
        alarm(105);
        char *env[] = {"PATH=/usr/bin:/bin", "LANG=C.UTF-8", NULL};
        execle("/usr/bin/python3", "python3", "-I", CLIENT, user, (const char *)remote, NULL, env);
        _exit(1);
    }
    close(fd[1]);
    if (pid < 0) { close(fd[0]); return PAM_AUTH_ERR; }
    FILE *io = fdopen(fd[0], "r");
    int sent = io && converse(pamh, io);
    if (io) fclose(io); else close(fd[0]);
    int status;
    pid_t result;
    do { result = waitpid(pid, &status, 0); } while (result < 0 && errno == EINTR);
    return sent && result == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0
        ? PAM_SUCCESS : PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_SUCCESS;
}
