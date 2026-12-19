// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// The environment of started programs: Android programs get it without the hook, rootfs
// programs with it.


static char **clean_env_for_system(char *const envp[]) {
    int count = 0;
    while (envp && envp[count]) count++;
    char **new_env = calloc(count + 3, sizeof(char *));
    int dst = 0;
    int has_path = 0;
    for (int i = 0; i < count; i++) {
        char first = envp[i][0];
        if (!((first == 'L' && (strncmp(envp[i], "LD_PRELOAD=", 11) == 0 ||
                                strncmp(envp[i], "LD_LIBRARY_PATH=", 16) == 0)) ||
              (first == 'C' && (strncmp(envp[i], "CORTEX_EXEC_RUNNER=", 19) == 0 ||
                                strncmp(envp[i], "CORTEX_EXEC_BIN=", 16) == 0)))) {
            if (first == 'P' && strncmp(envp[i], "PATH=", 5) == 0) {
                has_path = 1;
                size_t plen = strlen(envp[i]);
                char *new_path = malloc(plen + 64);
                if (new_path) {
                    snprintf(new_path, plen + 64, "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin:%s", envp[i] + 5);
                    new_env[dst++] = new_path;
                } else {
                    new_env[dst++] = envp[i];
                }
            } else {
                new_env[dst++] = envp[i];
            }
        }
    }
    if (!has_path) {
        new_env[dst++] = strdup("PATH=/system/bin:/system/xbin:/sbin:/vendor/bin");
    }
    new_env[dst] = NULL;
    return new_env;
}

static char **prepare_cortex_env(char *const envp[], const char *real_exe) {
    init_cortex_hook();
    int count = 0;
    int has_preload = 0;
    int has_ld_library_path = 0;
    int has_root = 0;
    int has_path = 0;
    int has_tmp = 0;

    const char *chosen_real_exe = (real_exe && real_exe[0] != '\0') ? real_exe : (g_real_exe[0] != '\0' ? g_real_exe : NULL);

    // Every variable is looked at on every exec, so only the names that start with its first letter
    // are compared
    int has_nt = 0;
    int has_exec_runner = 0;
    while (envp && envp[count]) {
        const char *e = envp[count];
        switch (e[0]) {
        case 'L':
            if (strncmp(e, "LD_PRELOAD=", 11) == 0) has_preload = 1;
            else if (strncmp(e, "LD_LIBRARY_PATH=", 16) == 0) has_ld_library_path = 1;
            break;
        case 'C':
            if (strncmp(e, "CORTEX_ROOT=", 12) == 0) has_root = 1;
            else if (strncmp(e, "CORTEX_NT=", 10) == 0) has_nt = 1;
            else if (strncmp(e, "CORTEX_EXEC_RUNNER=", 19) == 0) has_exec_runner = 1;
            break;
        case 'P':
            if (strncmp(e, "PATH=", 5) == 0) has_path = 1;
            break;
        case 'T':
            if (strncmp(e, "TMPDIR=", 7) == 0) has_tmp = 1;
            break;
        default:
            break;
        }
        count++;
    }

    // The nine entries that may be appended below, and the NULL
    char **new_env = calloc(count + 10, sizeof(char *));
    int dst = 0;
    // The ids this program runs with (ids.c): this process's, whatever the environment it passes
    // says, first in the block (the other end of a socket finds them there in /proc/PID/environ).
    // CORTEX_BECOME asks for root or the app's own user once and is not passed on.
    const char *become = NULL;
    for (int i = 0; i < count; i++) {
        if (envp[i][0] == 'C' && strncmp(envp[i], "CORTEX_BECOME=", 14) == 0) become = envp[i] + 14;
    }
    char *ids_env = ids_env_for_exec(real_exe, become);
    if (ids_env) new_env[dst++] = ids_env;
    for (int i = 0; i < count; i++) {
        // If we have an explicit real executable, drop the inherited entry to replace with the fresh target
        if (chosen_real_exe && envp[i][0] == 'C' && strncmp(envp[i], "CORTEX_REAL_EXE=", 16) == 0) {
            continue;
        }
        if (envp[i][0] == 'C' && (strncmp(envp[i], "CORTEX_IDS=", 11) == 0 || strncmp(envp[i], "CORTEX_BECOME=", 14) == 0)) {
            continue;
        }
        new_env[dst++] = envp[i];
    }

    // Exact-size strings: this runs before every exec, often in a freshly forked child where each
    // newly touched page is a copy-on-write fault.
    if (chosen_real_exe) {
        size_t len = strlen(chosen_real_exe);
        char *str = malloc(16 + len + 1);
        if (str) {
            memcpy(str, "CORTEX_REAL_EXE=", 16);
            memcpy(str + 16, chosen_real_exe, len + 1);
            new_env[dst++] = str;
        }
    }

    if (!has_preload && g_cortex_root[0] != '\0') {
        static const char hook_rel[] = "/usr/lib/libcortex-hook.so";
        size_t size = 11 + g_cortex_root_len + sizeof(hook_rel);
        char *str = malloc(size);
        if (str) {
            size_t n = cortex_append(str, size, 0, "LD_PRELOAD=", 11);
            n = cortex_append(str, size, n, g_cortex_root, g_cortex_root_len);
            cortex_append(str, size, n, hook_rel, sizeof(hook_rel) - 1);
            new_env[dst++] = str;
        }
    }
    if (!has_ld_library_path && g_cortex_root[0] != '\0') {
        size_t size = 16 + 1;
        for (size_t i = 0; i < sizeof(k_rootfs_lib_dirs) / sizeof(k_rootfs_lib_dirs[0]); i++) {
            size += 1 + g_cortex_root_len + strlen(k_rootfs_lib_dirs[i]);
        }
        char *str = malloc(size);
        if (str) {
            size_t n = cortex_append(str, size, 0, "LD_LIBRARY_PATH=", 16);
            append_rootfs_lib_dirs(str, size, n, 0);
            new_env[dst++] = str;
        }
    }
    if (!has_root && g_cortex_root[0] != '\0') {
        char *str = malloc(PATH_MAX + 16);
        if (str) {
            snprintf(str, PATH_MAX + 16, "CORTEX_ROOT=%s", g_cortex_root);
            new_env[dst++] = str;
        }
    }
    if (!has_exec_runner && g_exec_runner[0] != '\0') {
        size_t rlen = strlen(g_exec_runner);
        char *str = malloc(19 + rlen + 1);
        if (str) {
            memcpy(str, "CORTEX_EXEC_RUNNER=", 19);
            memcpy(str + 19, g_exec_runner, rlen + 1);
            new_env[dst++] = str;
        }
    }
    // This process looked for the ARM translator's files and found none: the programs it starts
    // need not look again (it takes a look at /proc/self/fd in each of them, see privileged.c)
    if (!has_nt && g_no_translator) {
        new_env[dst++] = strdup("CORTEX_NT=0");
    }
    if (!has_path) {
        new_env[dst++] = strdup("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    }
    if (!has_tmp && g_cortex_root[0] != '\0') {
        char *str = malloc(PATH_MAX + 16);
        if (str) {
            snprintf(str, PATH_MAX + 16, "TMPDIR=%s/tmp", g_cortex_root);
            new_env[dst++] = str;
        }
    }
    new_env[dst] = NULL;
    return new_env;
}

// Frees the block and the strings in it that are not the caller's. The caller's strings were copied
// in their own order (prepare_cortex_env, clean_env_for_system), so the search for each goes on from
// where the one before it was found and wraps around once: one pass over orig_env in the usual case
// instead of a whole pass for every variable (about 40 x 40 comparisons after each posix_spawn()).
static void free_modified_env(char **modified_env, char *const orig_env[]) {
    if (!modified_env) return;
    int orig_count = 0;
    while (orig_env && orig_env[orig_count] != NULL) orig_count++;
    int next = 0;
    for (int i = 0; modified_env[i] != NULL; i++) {
        int is_orig = 0;
        for (int k = 0; k < orig_count; k++) {
            int j = next + k;
            if (j >= orig_count) j -= orig_count;
            if (modified_env[i] == orig_env[j]) {
                is_orig = 1;
                next = j + 1;
                if (next >= orig_count) next = 0;
                break;
            }
        }
        if (!is_orig) {
            free(modified_env[i]);
        }
    }
    free(modified_env);
}

