#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <signal.h>
#include <thread>
#include <chrono>

#include <sys/ptrace.h> // <-- Added
#include <sys/wait.h>   // <-- Added
#include <errno.h>      // <-- Added for error checking

#define LOG_TAG "[OBSERVER_PTRACE] "
#define LOGI(...) printf(LOG_TAG __VA_ARGS__); printf("\n")

/**
 * @brief Launches an Android application using 'monkey'.
 */
bool launch_app(const std::string& package_name) {
    std::string command = "monkey -p " + package_name + " -c android.intent.category.LAUNCHER 1";
    LOGI("Executing: %s", command.c_str());
    int result = system(command.c_str());
    if (result == -1 || WEXITSTATUS(result) != 0) {
        LOGI("Failed to execute launch command.");
        // Continue, maybe it was already running
    }
    LOGI("Launch command issued. Waiting for process...");
    return true;
}

/**
 * @brief Gets the PID of a process using 'pidof'.
 */
pid_t get_pid(const std::string& package_name) {
    std::string command = "pidof -s " + package_name;
    FILE* pipe = popen(command.c_str(), "r");
    if (!pipe) return 0;
    char buffer[128];
    pid_t pid = 0;
    if (fgets(buffer, sizeof(buffer), pipe) != NULL) {
        pid = atoi(buffer);
    }
    pclose(pipe);
    return pid;
}

/**
 * @brief Reads the maps file for a PID and finds the library base address.
 */
uintptr_t find_library_base(pid_t pid, const std::string& lib_name) {
    std::string maps_path = "/proc/" + std::to_string(pid) + "/maps";
    std::ifstream maps_file(maps_path);
    if (!maps_file.is_open()) {
        return 0; // File might not exist yet or process died
    }

    std::string line;
    uintptr_t base_addr = 0;
    while (std::getline(maps_file, line)) {
        uintptr_t start = 0;
        char perms[8] = {0};
        char path[4096] = {0};
        int n = sscanf(line.c_str(), "%lx-%*x %7s %*s %*s %*s %4095[^\n]",
                       &start, perms, path);

        if (n == 3 && path[0] == '/' && strcmp(perms, "r-xp") == 0) {
            if (strstr(path, lib_name.c_str()) != nullptr) {
                base_addr = start;
                break;
            }
        }
    }
    maps_file.close();
    return base_addr;
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "Usage: ./observer_ptrace <package_name> <library_name>" << std::endl;
        std::cerr << "Example: ./observer_ptrace com.example.app libnative.so" << std::endl;
        return 1;
    }

    std::string package_name = argv[1];
    std::string library_name = argv[2];

    LOGI("Starting ptrace observer for package '%s', looking for library '%s'",
         package_name.c_str(), library_name.c_str());

    // 1. Launch the app
    launch_app(package_name);

    // 2. Find the PID (loop until found)
    pid_t target_pid = 0;
    LOGI("Searching for PID...");
    for (int i = 0; i < 20; ++i) { // Try for ~10 seconds
        target_pid = get_pid(package_name);
        if (target_pid > 0) {
            LOGI("Found target process with PID: %d", target_pid);
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }

    if (target_pid == 0) {
        LOGI("Could not find PID for '%s'. Exiting.", package_name.c_str());
        return 1;
    }

    // 3. Attach using ptrace
    LOGI("Attaching with ptrace...");
    if (ptrace(PTRACE_ATTACH, target_pid, NULL, NULL) == -1) {
        LOGI("PTRACE_ATTACH failed: %s. Are you root?", strerror(errno));
        return 1;
    }
    // Wait for the process to stop after attaching
    int status;
    waitpid(target_pid, &status, WUNTRACED);
    if (!WIFSTOPPED(status)) {
        LOGI("Process did not stop after attach? Status: %d. Detaching.", status);
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }
    LOGI("Attach successful. Continuing process...");
    if (ptrace(PTRACE_CONT, target_pid, NULL, NULL) == -1) {
        LOGI("PTRACE_CONT failed: %s", strerror(errno));
        ptrace(PTRACE_DETACH, target_pid, NULL, NULL);
        return 1;
    }

    // 4. Start monitoring loop
    LOGI("Starting continuous observation loop...");
    bool was_library_loaded = false;
    uintptr_t last_known_base = 0;
    bool attached = true; // Track ptrace attachment state

    while (attached) {
        // Check process status without blocking
        pid_t waited_pid = waitpid(target_pid, &status, WNOHANG | WUNTRACED);

        if (waited_pid == target_pid) {
            // The process changed state (exited, signaled, stopped)
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                LOGI("Target process PID %d exited/terminated. Exiting.", target_pid);
                attached = false; // Mark as detached (implicitly)
                break; // Exit the loop
            } else if (WIFSTOPPED(status)) {
                // Process stopped for some reason (e.g., signal, breakpoint)
                // We just continue it unless it's the exit signal
                int sig = WSTOPSIG(status);
                LOGI("Process stopped by signal: %d (%s). Continuing...", sig, strsignal(sig));
                if (ptrace(PTRACE_CONT, target_pid, NULL, (void*)((long)sig)) == -1) {
                     LOGI("PTRACE_CONT after stop failed: %s", strerror(errno));
                     attached = false; // Stop trying if we can't continue
                     break;
                }
            }
        } else if (waited_pid == -1) {
             // Error in waitpid (e.g., process died unexpectedly and wasn't waited on)
             LOGI("waitpid error: %s. Assuming process died.", strerror(errno));
             attached = false; // Stop monitoring
             break;
        }
        // If waited_pid == 0, the process is running normally.

        // Check for the library in the process's memory map
        uintptr_t current_base = find_library_base(target_pid, library_name);

        if (current_base != 0) {
            // Library is currently loaded
            if (!was_library_loaded || current_base != last_known_base) {
                LOGI(">>> Library '%s' FOUND at address: 0x%lx <<<",
                     library_name.c_str(), current_base);
                was_library_loaded = true;
                last_known_base = current_base;
            }
        } else {
            // Library is currently not loaded
            if (was_library_loaded) {
                LOGI("--- Library '%s' appears to have unloaded. ---", library_name.c_str());
                was_library_loaded = false;
                last_known_base = 0;
            }
        }

        // Wait before checking again
        std::this_thread::sleep_for(std::chrono::milliseconds(500)); // Check interval
    }

    // 5. Detach if we were still attached
    if (attached) {
        LOGI("Detaching ptrace...");
        // Ensure the process is stopped before detaching cleanly
        kill(target_pid, SIGSTOP); // Send STOP signal
        waitpid(target_pid, &status, WUNTRACED); // Wait for it to stop
        if(ptrace(PTRACE_DETACH, target_pid, NULL, NULL) == -1) {
             LOGI("PTRACE_DETACH failed: %s", strerror(errno));
        }
    }

    LOGI("Observer finished.");
    return 0;
}
