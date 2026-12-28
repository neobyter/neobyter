/* neobyter_sfx_stub.c -- ultra-small cross-platform self-extracting binary launcher stub
 * utilizes neobyterx (--unpack-sfx) to extract and sha-256-verify the rest of the executable
 * into a content-addressed cache directory, then executes it directly without a shell (cwe-78 safe). */
#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#elif !defined(_WIN32)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#endif

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#define sfx_fseek64 _fseeki64
#define sfx_ftell64 _ftelli64
#else
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <dlfcn.h>
#endif
#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#define sfx_fseek64 fseeko
#define sfx_ftell64 ftello
#endif

#define NBXP_TRAILER_LEN 72U
static const uint8_t k_nbxp_magic[8] = { 'N', 'B', 'X', 'P', 1U, 0U, 0U, 1U };

static uint64_t read_be64(const uint8_t *p) {
  uint64_t v = 0ULL;
  for (int i = 0; i < 8; ++i) v = (v << 8U) | (uint64_t)p[i];
  return v;
}

static int sfx_join2(char *dst, size_t cap, const char *a, const char *b) {
  size_t la = strlen(a), lb = strlen(b);
  while (la > 1U && (a[la - 1U] == '/' || a[la - 1U] == '\\')) la--;
  if (la + 1U + lb + 1U > cap) return 0;
  memcpy(dst, a, la);
#if defined(_WIN32)
  dst[la] = '\\';
#else
  dst[la] = '/';
#endif
  memcpy(dst + la + 1U, b, lb + 1U);
  return 1;
}

static int sfx_file_exists_exec(const char *p) {
#if defined(_WIN32)
  DWORD a = GetFileAttributesA(p);
  return (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY)) ? 1 : 0;
#else
  return (access(p, X_OK) == 0) ? 1 : 0;
#endif
}

static int sfx_resolve_self_path(const char *argv0, char *out, size_t cap) {
#if defined(_WIN32)
  DWORD n = GetModuleFileNameA(NULL, out, (DWORD)cap);
  if (n > 0U && n < (DWORD)cap) return 1;
#elif defined(__linux__)
  ssize_t n = readlink("/proc/self/exe", out, cap - 1U);
  if (n > 0) { out[n] = '\0'; return 1; }
#elif defined(__APPLE__)
  int (*fn)(char *, uint32_t *) = NULL;
  *(void **)(&fn) = dlsym(RTLD_DEFAULT, "_NSGetExecutablePath");
  uint32_t sz = (uint32_t)cap;
  if (fn && fn(out, &sz) == 0) return 1;
#endif
  if (argv0 && argv0[0]) {
    if (strchr(argv0, '/') || strchr(argv0, '\\')) {
      if (strlen(argv0) < cap) { strcpy(out, argv0); return 1; }
    } else {
      const char *pe = getenv("PATH");
      if (pe) {
        const char *s = pe;
        while (*s) {
#if defined(_WIN32)
          const char *e = strchr(s, ';');
#else
          const char *e = strchr(s, ':');
#endif
          size_t dl = e ? (size_t)(e - s) : strlen(s);
          if (dl > 0U && dl < PATH_MAX) {
            char d[PATH_MAX], cand[PATH_MAX];
            memcpy(d, s, dl); d[dl] = '\0';
            if (sfx_join2(cand, sizeof(cand), d, argv0) && sfx_file_exists_exec(cand)) {
              if (strlen(cand) < cap) { strcpy(out, cand); return 1; }
            }
          }
          if (!e) break;
          s = e + 1;
        }
      }
    }
  }
  return 0;
}

static int sfx_find_neobyterx(const char *self_path, char *out, size_t cap) {
#if defined(_WIN32)
  const char *nbx_name = "neobyterx.exe";
#else
  const char *nbx_name = "neobyterx";
#endif
  const char *env_bin = getenv("NEOBYTERX_BIN");
  if (env_bin && env_bin[0] && sfx_file_exists_exec(env_bin) && strlen(env_bin) < cap) {
    strcpy(out, env_bin);
    return 1;
  }
  const char *sl1 = strrchr(self_path, '/');
  const char *sl2 = strrchr(self_path, '\\');
  const char *sl  = (sl1 && sl2) ? ((sl1 > sl2) ? sl1 : sl2) : (sl1 ? sl1 : sl2);
  if (sl) {
    size_t dl = (size_t)(sl - self_path);
    if (dl > 0U && dl < PATH_MAX) {
      char dir[PATH_MAX];
      memcpy(dir, self_path, dl); dir[dl] = '\0';
#ifdef SFX_TARGET_NBX
      if (sfx_join2(out, cap, dir, SFX_TARGET_NBX) && sfx_file_exists_exec(out)) return 1;
#endif
      if (sfx_join2(out, cap, dir, nbx_name) && sfx_file_exists_exec(out)) return 1;
    }
  }
  const char *pe = getenv("PATH");
  if (pe) {
    const char *s = pe;
    while (*s) {
#if defined(_WIN32)
      const char *e = strchr(s, ';');
#else
      const char *e = strchr(s, ':');
#endif
      size_t dl = e ? (size_t)(e - s) : strlen(s);
      if (dl > 0U && dl < PATH_MAX) {
        char d[PATH_MAX];
        memcpy(d, s, dl); d[dl] = '\0';
        if (sfx_join2(out, cap, d, nbx_name) && sfx_file_exists_exec(out)) return 1;
      }
      if (!e) break;
      s = e + 1;
    }
  }
  return 0;
}

static int sfx_resolve_cache_dir(char *out, size_t cap) {
  const char *ec = getenv("NEOBYTERX_CACHE_DIR");
  if (ec && ec[0] && strlen(ec) < cap) {
    strcpy(out, ec);
#if defined(_WIN32)
    (void)_mkdir(out);
#else
    (void)mkdir(out, 0700);
#endif
    return 1;
  }
#if defined(_WIN32)
  const char *base = getenv("LOCALAPPDATA");
  if (!base || !base[0]) base = getenv("TEMP");
  if (!base || !base[0]) base = ".";
  if (!sfx_join2(out, cap, base, "neobyterx-sfx")) return 0;
  (void)_mkdir(out);
  return 1;
#else
  char sub[64];
  snprintf(sub, sizeof(sub), "neobyterx-sfx-%u", (unsigned)getuid());
  const char *td = getenv("TMPDIR");
  if (td && td[0]) {
    if (!sfx_join2(out, cap, td, sub)) return 0;
    (void)mkdir(out, 0700);
    return 1;
  }
  const char *xdg = getenv("XDG_CACHE_HOME");
  if (xdg && xdg[0]) {
    if (!sfx_join2(out, cap, xdg, sub)) return 0;
    (void)mkdir(out, 0700);
    return 1;
  }
  if (!sfx_join2(out, cap, "/tmp", sub)) return 0;
  (void)mkdir(out, 0700);
  return 1;
#endif
}

#if defined(_WIN32)
static int sfx_append_win_arg(char *cmd, size_t cap, size_t *pos, const char *arg) {
  size_t p = *pos;
  if (p > 0U) { if (p + 1U >= cap) return 0; cmd[p++] = ' '; }
  if (p + 2U >= cap) return 0;
  cmd[p++] = '"';
  for (size_t i = 0U; arg[i]; ++i) {
    if (arg[i] == '"') { if (p + 2U >= cap) return 0; cmd[p++] = '\\'; }
    if (p + 2U >= cap) return 0;
    cmd[p++] = arg[i];
  }
  cmd[p++] = '"';
  cmd[p] = '\0';
  *pos = p;
  return 1;
}

static int sfx_spawn_wait_win32(const char *exe, char *const argv[], int argc) {
  char cmd[32768];
  size_t pos = 0U;
  cmd[0] = '\0';
  for (int i = 0; i < argc; ++i) {
    if (!sfx_append_win_arg(cmd, sizeof(cmd), &pos, argv[i])) return 1;
  }
  STARTUPINFOA si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof(si));
  memset(&pi, 0, sizeof(pi));
  si.cb = (DWORD)sizeof(si);
  if (!CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) return 1;
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 1;
  GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return (int)code;
}
#endif

int main(int argc, char **argv) {
  typedef struct {
    char self_path[PATH_MAX];
    char cache_dir[PATH_MAX];
    char cached_exe[PATH_MAX];
    char nbx_path[PATH_MAX];
  } sfx_paths_t;
  sfx_paths_t *ps = (sfx_paths_t *)calloc(1U, sizeof(*ps));
  if (!ps) return 1;

  if (!sfx_resolve_self_path(argc > 0 ? argv[0] : NULL, ps->self_path, sizeof(ps->self_path))) {
    fprintf(stderr, "[neobyter-sfx] error: cannot resolve executable path.\n");
    free(ps); return 1;
  }

  FILE *fp = fopen(ps->self_path, "rb");
  if (!fp) { free(ps); return 1; }
  if (sfx_fseek64(fp, 0, SEEK_END) != 0) { fclose(fp); free(ps); return 1; }
  int64_t fsz = (int64_t)sfx_ftell64(fp);
  uint8_t tr[NBXP_TRAILER_LEN];
  if (fsz < (int64_t)NBXP_TRAILER_LEN + 16LL ||
      sfx_fseek64(fp, fsz - (int64_t)NBXP_TRAILER_LEN, SEEK_SET) != 0 ||
      fread(tr, 1U, NBXP_TRAILER_LEN, fp) != NBXP_TRAILER_LEN ||
      memcmp(tr, k_nbxp_magic, 8U) != 0) {
    fclose(fp);
    fprintf(stderr, "[neobyter-sfx] error: missing nbxp self-extracting payload trailer.\n");
    free(ps); return 1;
  }
  fclose(fp);

  uint64_t raw_len = read_be64(tr + 24U);
  char hex[80];
  static const char *const k_hx = "0123456789abcdef";
  memcpy(hex, "nbx_", 4U);
  for (int i = 0; i < 32; ++i) {
    hex[4 + i * 2]     = k_hx[(tr[36 + i] >> 4U) & 0x0FU];
    hex[4 + i * 2 + 1] = k_hx[tr[36 + i] & 0x0FU];
  }
#if defined(_WIN32)
  memcpy(hex + 68, ".exe", 5U);
#else
  hex[68] = '\0';
#endif

  if (!sfx_resolve_cache_dir(ps->cache_dir, sizeof(ps->cache_dir)) ||
      !sfx_join2(ps->cached_exe, sizeof(ps->cached_exe), ps->cache_dir, hex)) {
    free(ps); return 1;
  }

  struct stat st;
  int need_unpack = 1;
  if (stat(ps->cached_exe, &st) == 0 && (uint64_t)st.st_size == raw_len && sfx_file_exists_exec(ps->cached_exe)) {
#if !defined(_WIN32)
    if (st.st_uid == getuid()) need_unpack = 0;
#else
    need_unpack = 0;
#endif
  }

  if (need_unpack) {
    if (!sfx_find_neobyterx(ps->self_path, ps->nbx_path, sizeof(ps->nbx_path))) {
      fprintf(stderr, "[neobyter-sfx] error: neobyterx extractor not found alongside executable or in PATH.\n");
      free(ps); return 1;
    }
#if defined(_WIN32)
    char *uargv[5];
    uargv[0] = ps->nbx_path;
    uargv[1] = (char *)"--unpack-sfx";
    uargv[2] = ps->self_path;
    uargv[3] = ps->cached_exe;
    uargv[4] = NULL;
    if (sfx_spawn_wait_win32(ps->nbx_path, uargv, 4) != 0) { free(ps); return 1; }
#else
    pid_t pid = fork();
    if (pid < 0) { free(ps); return 1; }
    if (pid == 0) {
      char *uargv[5];
      uargv[0] = ps->nbx_path;
      uargv[1] = (char *)"--unpack-sfx";
      uargv[2] = ps->self_path;
      uargv[3] = ps->cached_exe;
      uargv[4] = NULL;
      execv(ps->nbx_path, uargv);
      _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
      if (errno != EINTR) { free(ps); return 1; }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
      free(ps);
      return (WIFEXITED(status) && WEXITSTATUS(status) != 0) ? WEXITSTATUS(status) : 1;
    }
#endif
    if (stat(ps->cached_exe, &st) != 0 || (uint64_t)st.st_size != raw_len) {
      free(ps); return 1;
    }
  }

#if defined(_WIN32)
  int rc = sfx_spawn_wait_win32(ps->cached_exe, argv, argc);
  free(ps);
  return rc;
#else
  setenv("NEOBYTER_SELF_EXE", ps->self_path, 1);
  char target[PATH_MAX];
  strcpy(target, ps->cached_exe);
  free(ps);
  execv(target, argv);
  perror("[neobyter-sfx] execv");
  return 127;
#endif
}
