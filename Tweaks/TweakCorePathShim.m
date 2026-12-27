#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <fcntl.h>
#import <limits.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>
#import <dlfcn.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <dirent.h>
#import <unistd.h>
#import <spawn.h>
#import <errno.h>

#ifndef O_TMPFILE
#define O_TMPFILE 0
#endif


// Internal Darwin libc entry points that callers often use directly.
extern int __open(const char *, int, ...);
extern int __openat(int, const char *, int, ...);
extern int __stat(const char *, struct stat *);
extern int __lstat(const char *, struct stat *);
extern int __access(const char *, int);
extern int __unlink(const char *);
extern int __mkdir(const char *, mode_t);
extern ssize_t __readlink(const char *, char *, size_t);
extern int __rename(const char *, const char *);

static char gTCRoot[PATH_MAX];

static void TCRootInit(void) {
    if (gTCRoot[0]) return;
    const char *env = getenv("TWEAKCORE_ROOT");
    if (env && env[0]) {
        strlcpy(gTCRoot, env, sizeof(gTCRoot));
        return;
    }
    Dl_info info = {0};
    if (dladdr((const void *)&TCRootInit, &info) && info.dli_fname) {
        NSString *path = [NSString stringWithUTF8String:info.dli_fname];
        NSString *shims = [path stringByDeletingLastPathComponent];
        if ([shims.lastPathComponent isEqualToString:@"Shims"]) {
            strlcpy(gTCRoot, [shims stringByDeletingLastPathComponent]
                .fileSystemRepresentation, sizeof(gTCRoot));
            return;
        }
    }
    strlcpy(gTCRoot, "/var/mobile/TweakCore", sizeof(gTCRoot));
}

static const char *TCMappedPathInto(const char *path, char *buffer, size_t size) {
    TCRootInit();
    if (!path) return path;
    if (strncmp(path, "/var/jb", 7) == 0 &&
        (path[7] == '\0' || path[7] == '/')) {
        snprintf(buffer, size, "%s/rootfs/var/jb%s", gTCRoot, path + 7);
        return buffer;
    }
    if (strncmp(path, "/var/mobile/TweakCore", 21) == 0 &&
        (path[21] == '\0' || path[21] == '/')) {
        snprintf(buffer, size, "%s%s", gTCRoot, path + 21);
        return buffer;
    }
    return path;
}

static const char *TCMappedPath(const char *path) {
    static _Thread_local char buffer[PATH_MAX];
    return TCMappedPathInto(path, buffer, sizeof(buffer));
}

int tc_open(const char *path, int flags, ...) {
    static int (*orig)(const char *, int, ...) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "open");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    return orig ? orig(TCMappedPath(path), flags, mode) : -1;
}

int tc_openat(int fd, const char *path, int flags, ...) {
    static int (*orig)(int, const char *, int, ...) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "openat");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    return orig ? orig(fd, TCMappedPath(path), flags, mode) : -1;
}

int tc_stat(const char *path, struct stat *buf) {
    static int (*orig)(const char *, struct stat *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "stat");
    return orig ? orig(TCMappedPath(path), buf) : -1;
}

int tc_lstat(const char *path, struct stat *buf) {
    static int (*orig)(const char *, struct stat *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "lstat");
    return orig ? orig(TCMappedPath(path), buf) : -1;
}

int tc_access(const char *path, int mode) {
    static int (*orig)(const char *, int) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "access");
    return orig ? orig(TCMappedPath(path), mode) : -1;
}

FILE *tc_fopen(const char *path, const char *mode) {
    static FILE *(*orig)(const char *, const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "fopen");
    return orig ? orig(TCMappedPath(path), mode) : NULL;
}

DIR *tc_opendir(const char *path) {
    static DIR *(*orig)(const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "opendir");
    return orig ? orig(TCMappedPath(path)) : NULL;
}

int tc_unlink(const char *path) {
    static int (*orig)(const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "unlink");
    return orig ? orig(TCMappedPath(path)) : -1;
}

int tc_mkdir(const char *path, mode_t mode) {
    static int (*orig)(const char *, mode_t) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "mkdir");
    return orig ? orig(TCMappedPath(path), mode) : -1;
}

ssize_t tc_readlink(const char *path, char *buf, size_t bufsiz) {
    static ssize_t (*orig)(const char *, char *, size_t) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "readlink");
    return orig ? orig(TCMappedPath(path), buf, bufsiz) : -1;
}

int tc_fstatat(int fd, const char *path, struct stat *buf, int flags) {
    static int (*orig)(int, const char *, struct stat *, int) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "fstatat");
    return orig ? orig(fd, TCMappedPath(path), buf, flags) : -1;
}

int tc_statfs(const char *path, struct statfs *buf) {
    static int (*orig)(const char *, struct statfs *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "statfs");
    return orig ? orig(TCMappedPath(path), buf) : -1;
}

int tc_rename(const char *from, const char *to) {
    static int (*orig)(const char *, const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "rename");
    char fromBuf[PATH_MAX], toBuf[PATH_MAX];
    const char *f = TCMappedPathInto(from, fromBuf, sizeof(fromBuf));
    const char *t = TCMappedPathInto(to, toBuf, sizeof(toBuf));
    return orig ? orig(f, t) : -1;
}

int tc_rmdir(const char *path) {
    static int (*orig)(const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "rmdir");
    return orig ? orig(TCMappedPath(path)) : -1;
}

char *tc_realpath(const char *path, char *resolved) {
    static char *(*orig)(const char *, char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "realpath");
    return orig ? orig(TCMappedPath(path), resolved) : NULL;
}

int tc_faccessat(int fd, const char *path, int mode, int flags) {
    static int (*orig)(int, const char *, int, int) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "faccessat");
    return orig ? orig(fd, TCMappedPath(path), mode, flags) : -1;
}

int tc_unlinkat(int fd, const char *path, int flags) {
    static int (*orig)(int, const char *, int) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "unlinkat");
    return orig ? orig(fd, TCMappedPath(path), flags) : -1;
}

int tc_mkdirat(int fd, const char *path, mode_t mode) {
    static int (*orig)(int, const char *, mode_t) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "mkdirat");
    return orig ? orig(fd, TCMappedPath(path), mode) : -1;
}

int tc_renameat(int fromfd, const char *from, int tofd, const char *to) {
    static int (*orig)(int, const char *, int, const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "renameat");
    char fromBuf[PATH_MAX], toBuf[PATH_MAX];
    const char *f = TCMappedPathInto(from, fromBuf, sizeof(fromBuf));
    const char *t = TCMappedPathInto(to, toBuf, sizeof(toBuf));
    return orig ? orig(fromfd, f, tofd, t) : -1;
}

int tc___open(const char *path, int flags, ...) {
    static int (*orig)(const char *, int, ...) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__open");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    return orig ? orig(TCMappedPath(path), flags, mode) : -1;
}

int tc___openat(int fd, const char *path, int flags, ...) {
    static int (*orig)(int, const char *, int, ...) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__openat");
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    return orig ? orig(fd, TCMappedPath(path), flags, mode) : -1;
}

int tc___stat(const char *path, struct stat *buf) {
    static int (*orig)(const char *, struct stat *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__stat");
    return orig ? orig(TCMappedPath(path), buf) : -1;
}

int tc___lstat(const char *path, struct stat *buf) {
    static int (*orig)(const char *, struct stat *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__lstat");
    return orig ? orig(TCMappedPath(path), buf) : -1;
}

int tc___access(const char *path, int mode) {
    static int (*orig)(const char *, int) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__access");
    return orig ? orig(TCMappedPath(path), mode) : -1;
}

int tc___unlink(const char *path) {
    static int (*orig)(const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__unlink");
    return orig ? orig(TCMappedPath(path)) : -1;
}

int tc___mkdir(const char *path, mode_t mode) {
    static int (*orig)(const char *, mode_t) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__mkdir");
    return orig ? orig(TCMappedPath(path), mode) : -1;
}

ssize_t tc___readlink(const char *path, char *buf, size_t bufsiz) {
    static ssize_t (*orig)(const char *, char *, size_t) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__readlink");
    return orig ? orig(TCMappedPath(path), buf, bufsiz) : -1;
}

int tc___rename(const char *from, const char *to) {
    static int (*orig)(const char *, const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "__rename");
    char fromBuf[PATH_MAX], toBuf[PATH_MAX];
    const char *f = TCMappedPathInto(from, fromBuf, sizeof(fromBuf));
    const char *t = TCMappedPathInto(to, toBuf, sizeof(toBuf));
    return orig ? orig(f, t) : -1;
}

int tc_posix_spawn(pid_t *pid, const char *path,
                   const posix_spawn_file_actions_t *actions,
                   const posix_spawnattr_t *attr,
                   char *const argv[], char *const envp[]) {
    static int (*orig)(pid_t *, const char *,
                       const posix_spawn_file_actions_t *,
                       const posix_spawnattr_t *,
                       char *const[], char *const[]) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "posix_spawn");
    return orig ? orig(pid, TCMappedPath(path), actions, attr, argv, envp) : ENOSYS;
}

int tc_posix_spawnp(pid_t *pid, const char *file,
                    const posix_spawn_file_actions_t *actions,
                    const posix_spawnattr_t *attr,
                    char *const argv[], char *const envp[]) {
    static int (*orig)(pid_t *, const char *,
                       const posix_spawn_file_actions_t *,
                       const posix_spawnattr_t *,
                       char *const[], char *const[]) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "posix_spawnp");
    return orig ? orig(pid, TCMappedPath(file), actions, attr, argv, envp) : ENOSYS;
}

int tc_execve(const char *path, char *const argv[], char *const envp[]) {
    static int (*orig)(const char *, char *const[], char *const[]) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "execve");
    return orig ? orig(TCMappedPath(path), argv, envp) : ENOSYS;
}

void *tc_dlopen(const char *path, int flags) {
    static void *(*orig)(const char *, int) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "dlopen");
    if (!orig) return NULL;
    if (!path) return orig(path, flags);
    return orig(TCMappedPath(path), flags);
}

__attribute__((used)) static struct {
    const void *replacement;
    const void *replacee;
} _tc_interposers[] __attribute__((section("__DATA,__interpose"))) = {
    {(const void *)tc_open, (const void *)open},
    {(const void *)tc_openat, (const void *)openat},
    {(const void *)tc_stat, (const void *)stat},
    {(const void *)tc_lstat, (const void *)lstat},
    {(const void *)tc_access, (const void *)access},
    {(const void *)tc_fopen, (const void *)fopen},
    {(const void *)tc_opendir, (const void *)opendir},
    {(const void *)tc_unlink, (const void *)unlink},
    {(const void *)tc_mkdir, (const void *)mkdir},
    {(const void *)tc_readlink, (const void *)readlink},
    {(const void *)tc_fstatat, (const void *)fstatat},
    {(const void *)tc_statfs, (const void *)statfs},
    {(const void *)tc_rename, (const void *)rename},
    {(const void *)tc_rmdir, (const void *)rmdir},
    {(const void *)tc_realpath, (const void *)realpath},
    {(const void *)tc_faccessat, (const void *)faccessat},
    {(const void *)tc_unlinkat, (const void *)unlinkat},
    {(const void *)tc_mkdirat, (const void *)mkdirat},
    {(const void *)tc_renameat, (const void *)renameat},
    {(const void *)tc_dlopen, (const void *)dlopen},
    {(const void *)tc___open, (const void *)__open},
    {(const void *)tc___openat, (const void *)__openat},
    {(const void *)tc___stat, (const void *)__stat},
    {(const void *)tc___lstat, (const void *)__lstat},
    {(const void *)tc___access, (const void *)__access},
    {(const void *)tc___unlink, (const void *)__unlink},
    {(const void *)tc___mkdir, (const void *)__mkdir},
    {(const void *)tc___readlink, (const void *)__readlink},
    {(const void *)tc___rename, (const void *)__rename},
    {(const void *)tc_posix_spawn, (const void *)posix_spawn},
    {(const void *)tc_posix_spawnp, (const void *)posix_spawnp},
    {(const void *)tc_execve, (const void *)execve},
};
