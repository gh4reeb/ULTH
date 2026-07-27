#!/bin/bash
# lib/processes.sh - Process analysis module
# Fixed version with proper memfd handling and memory analysis

check_processes() {
    local section="Processes"
    log_info "Checking processes..."
    
    check_deleted_executables
    check_temp_executables
    check_anonymous_memory
    check_hidden_processes
    check_suspicious_parents
    check_process_reputation
}

# Fixed: Properly exclude memfd and other legitimate in-memory files
check_deleted_executables() {
    local func_name="check_deleted_executables"
    
    # Get processes with deleted executables from /proc
    # Exclude memfd: (legitimate memory file descriptors)
    # Exclude /dev/shm/ shared memory (often legitimate)
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        
        local pid=$(echo "$line" | awk '{print $1}')
        local exe_path=$(echo "$line" | awk '{print $NF}')
        
        # Skip memfd: entries - these are NOT deleted executables
        # memfd is a legitimate kernel feature for anonymous files in memory
        if [[ "$exe_path" == *"/memfd:"* ]]; then
            continue
        fi
        
        # Skip shared memory entries
        if [[ "$exe_path" == *"/dev/shm/"* ]]; then
            continue
        fi
        
        # Skip if in whitelist
        if is_whitelisted "deleted_exec" "$exe_path" "$pid"; then
            continue
        fi
        
        # Get additional context for investigation
        local cmdline=""
        local cwd=""
        local parent=""
        if [[ -f "/proc/$pid/cmdline" ]]; then
            cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | head -c 500)
        fi
        if [[ -L "/proc/$pid/cwd" ]]; then
            cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null)
        fi
        if [[ -f "/proc/$pid/stat" ]]; then
            parent=$(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null)
            local parent_cmd=""
            if [[ -n "$parent" && -f "/proc/$parent/cmdline" ]]; then
                parent_cmd=$(tr '\0' ' ' < "/proc/$parent/cmdline" 2>/dev/null | head -c 200)
            fi
        fi
        
        # Get full lsof-style info
        local lsof_info=$(lsof -p "$pid" 2>/dev/null | grep -E "DEL|memfd" | head -5)
        
        add_finding "$section" "HIGH" "High" \
            "Process with deleted executable: PID $pid" \
            "Executable: $exe_path
Command: $cmdline
CWD: $cwd
Parent PID: $parent ($parent_cmd)
 $lsof_info" \
            "Running a deleted binary may indicate fileless malware. Verify if this is expected (e.g., updated packages, apt/dnf holding old files)." \
            "T1059.004,T1070.004"
            
    done < <(
        # Use find to locate deleted executables - more reliable than lsof parsing
        # This checks the actual exe symlink in /proc
        for pid in /proc/[0-9]*/exe; do
            if [[ -L "$pid" && ! -e "$pid" ]]; then
                target=$(readlink "$pid" 2>/dev/null)
                if [[ -n "$target" && "$target" != *"(deleted)"* ]]; then
                    echo "$target (deleted) ${pid#/proc/} ${pid%/*}"
                elif [[ "$target" == *"(deleted)"* ]]; then
                    echo "$target ${pid#/proc/} ${pid%/*}"
                fi
            fi
        done 2>/dev/null
    )
}

# Fixed: Properly identify processes running from temp directories
check_temp_executables() {
    local func_name="check_temp_executables"
    local temp_dirs=("/tmp" "/var/tmp" "/dev/shm" "/run/user" "/tmp/.X11-unix")
    
    while IFS= read -r pid; do
        [ -z "$pid" ] && continue
        
        local exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
        [ -z "$exe" ] && continue
        
        # Check if running from temp directory
        local is_temp=0
        for dir in "${temp_dirs[@]}"; do
            if [[ "$exe" == "$dir"* ]]; then
                is_temp=1
                break
            fi
        done
        
        [[ $is_temp -eq 0 ]] && continue
        
        # Skip whitelisted
        if is_whitelisted "temp_exec" "$exe" "$pid"; then
            continue
        fi
        
        # Get full context
        local cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | head -c 500)
        local user=$(stat -c '%U' "/proc/$pid" 2>/dev/null)
        local cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null)
        local parent=$(awk '{print $4}' "/proc/$pid/stat" 2>/dev/null)
        local parent_cmd=""
        if [[ -n "$parent" && "$parent" -gt 0 && -f "/proc/$parent/cmdline" ]]; then
            parent_cmd=$(tr '\0' ' ' < "/proc/$parent/cmdline" 2>/dev/null | head -c 200)
        fi
        
        # Check for download indicators in cmdline
        local download_indicators=""
        if echo "$cmdline" | grep -qiE "curl|wget|python.*-c|bash.*-c|nc |ncat|socat"; then
            download_indicators="[!] Download/execution pattern detected in command line"
        fi
        
        add_finding "$section" "HIGH" "High" \
            "Process executing from temporary directory: $exe" \
            "PID: $pid
User: $user
Command: $cmdline
CWD: $cwd
Parent: $parent ($parent_cmd)
 $download_indicators" \
            "Investigate if this is legitimate. Check for malware downloaders or loaders." \
            "T1059.004,T1105"
            
    done < <(ls -d /proc/[0-9]* 2>/dev/null | sed 's|/proc/||')
}

# Fixed: Actually check for anonymous executable memory (no file backing)
check_anonymous_memory() {
    local func_name="check_anonymous_memory"
    
    # Only check PIDs that are NOT in whitelist
    for pid_dir in /proc/[0-9]*; do
        pid=${pid_dir##*/}
        [[ ! -f "$pid_dir/maps" ]] && continue
        
        # Skip kernel threads
        [[ -f "$pid_dir/stat" ]] || continue
        local flags=$(awk '{print $9}' "$pid_dir/stat" 2>/dev/null)
        [[ "$flags" == *"+"* ]] && continue  # Kernel thread
        
        # Skip whitelisted PIDs
        local cmdline=$(tr '\0' ' ' < "$pid_dir/cmdline" 2>/dev/null | head -c 200)
        if is_whitelisted "anon_mem" "$cmdline" "$pid"; then
            continue
        fi
        
        # Look for TRUE anonymous executable memory:
        # - Has 'x' permission (executable)
        # - Has no file path (anonymous) - this is the key!
        # - Not a huge region (JIT compilers create large regions)
        local anon_exec=$(grep -E '^[0-9a-f]+-[0-9a-f]+ [rwxsp-]{4} [rwxsp-]{4} [0-9a-f]+ [0-9a-f]+ ' "$pid_dir/maps" 2>/dev/null | \
            grep -v '/' | \
            grep 'x' | \
            awk -F' ' '{
                # Parse size
                split($1, addr, "-");
                size = strtonum("0x" addr[2]) - strtonum("0x" addr[1]);
                # Skip very small regions (< 4KB) and very large (> 10MB, likely JIT)
                if (size >= 4096 && size <= 10485760) print size, $0;
            }' 2>/dev/null)
        
        if [[ -n "$anon_exec" ]]; then
            # Get process info
            local exe=$(readlink -f "$pid_dir/exe" 2>/dev/null)
            local user=$(stat -c '%U' "$pid_dir" 2>/dev/null)
            local total_anon_size=$(echo "$anon_exec" | awk '{sum+=$1} END {print sum}')
            
            # Only report if significant anonymous executable memory
            if [[ $total_anon_size -gt 65536 ]]; then
                add_finding "$section" "HIGH" "Medium" \
                    "Anonymous executable memory in PID $pid" \
                    "Process: $exe
User: $user
Command: $cmdline
Total anonymous executable: $((total_anon_size / 1024)) KB
Regions:
 $(echo "$anon_exec" | head -10 | awk '{$1=""; print "  "$0}')" \
                    "Anonymous executable memory (no file backing) can indicate injected code, packed binaries, or shellcode. JIT compilers (Python, Java, JS) also create these." \
                    "T1059.004,T1036.001,T1055.001"
            fi
        fi
    done
}

# NEW: Check for hidden processes (PID mismatches)
check_hidden_processes() {
    local func_name="check_hidden_processes"
    
    # Get PIDs from /proc
    local proc_pids=$(ls -d /proc/[0-9]* 2>/dev/null | sed 's|/proc/||' | sort -n)
    
    # Get PIDs from ps
    local ps_pids=$(ps -eo pid --no-headers 2>/dev/null | sort -n)
    
    # Check for differences
    local hidden_in_ps=$(comm -23 <(echo "$proc_pids") <(echo "$ps_pids"))
    local hidden_in_proc=$(comm -13 <(echo "$proc_pids") <(echo "$ps_pids"))
    
    if [[ -n "$hidden_in_ps" ]]; then
        add_finding "$section" "HIGH" "High" \
            "Processes hidden from ps command detected" \
            "PIDs in /proc but not in ps: $hidden_in_ps
This may indicate a rootkit using LD_PRELOAD or ps binary replacement." \
            "Investigate immediately. Compare /proc entries with ps output. Check for LD_PRELOAD in environment." \
            "T1014,T1562.001"
    fi
    
    if [[ -n "$hidden_in_proc" ]]; then
        add_finding "$section" "MEDIUM" "Medium" \
            "Ghost processes in ps output" \
            "PIDs in ps but not in /proc: $hidden_in_proc
May indicate PID reuse race condition or ps caching issue." \
            "Typically benign. Re-run scan to confirm." \
            ""
    fi
}

# NEW: Check for suspicious parent processes
check_suspicious_parents() {
    local func_name="check_suspicious_parents"
    
    # Common legitimate parents
    local legit_parents=("init" "systemd" "sshd" "login" "gdm" "lightdm" "bash" "zsh" "cron" "crond" "atd" "xinit" "gnome-shell" "kwin")
    
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        
        local pid=$(echo "$line" | awk '{print $2}')
        local ppid=$(echo "$line" | awk '{print $3}')
        local user=$(echo "$line" | awk '{print $1}')
        local cmd=$(echo "$line" | awk '{for(i=11;i<=NF;i++) printf "%s ", $i; print ""}')
        
        # Get parent command
        local pcmd=""
        if [[ -n "$ppid" && -f "/proc/$ppid/cmdline" ]]; then
            pcmd=$(tr '\0' ' ' < "/proc/$ppid/cmdline" 2>/dev/null | head -c 200)
        fi
        
        # Check for suspicious patterns
        # 1. Shell spawning network tools
        if echo "$cmd" | grep -qE "^(sh|bash|zsh|dash)" && \
           echo "$cmd" | grep -qiE "curl|wget|nc |ncat|socat|python|perl|ruby"; then
            add_finding "$section" "HIGH" "High" \
                "Shell spawning network tool: PID $pid" \
                "User: $user
Command: $cmd
Parent: $ppid ($pcmd)" \
                "Attackers often use shells to download and execute payloads." \
                "T1059.004,T1105"
        fi
        
        # 2. Unusual parent-child relationships
        if [[ -n "$pcmd" ]] && ! is_legitimate_parent "$pcmd" "$cmd"; then
            add_finding "$section" "MEDIUM" "Medium" \
                "Unusual parent-child process relationship" \
                "PID: $pid, PPID: $ppid
Child: $cmd
Parent: $pcmd" \
                "Verify this relationship is expected for your environment." \
                "T1059.004"
        fi
        
    done < <(ps -eo user,pid,ppid,stat,time,rss,%mem,%cpu,args --no-headers 2>/dev/null)
}

is_legitimate_parent() {
    local parent="$1"
    local child="$2"
    
    # Define known good parent-child relationships
    case "$parent" in
        *"sshd"*|*"ssh"*) 
            case "$child" in
                *"bash"*|*"sh"*|*"zsh"*|*"sftp-server"*|*"scp"*) return 0 ;;
            esac
            ;;
        *"cron"*|*"crond"*)
            case "$child" in
                *"sh"*|*"bash"*|*"python"*|*"php"*|*"run-parts"*) return 0 ;;
            esac
            ;;
        *"gnome-shell"*|*"gdm"*|*"lightdm"*)
            case "$child" in
                *"gnome-"*|*"gsd-"*|*"xdg-"*|*"dbus"*|*"pulseaudio"*|*"pipewire"*) return 0 ;;
            esac
            ;;
    esac
    return 1
}

# NEW: Check process reputation against known good/bad
check_process_reputation() {
    local func_name="check_process_reputation"
    
    # Check for known malicious process names
    local malicious_patterns=(
        "cryptominer" "xmrig" "minerd" "cpuminer" 
        "reverse_shell" "ncat.*-e" "nc.*-e"
        "mimipenguin" "mimikatz"
        "meterpreter" "msfvenom"
        "bloodhound" "sharphound"
        "nmap.*-sS" "nikto" "gobuster" "dirb" "dirbuster"
        "hashcat" "john" "hydra"
        "aircrack" "wifite"
    )
    
    for pid_dir in /proc/[0-9]*; do
        pid=${pid_dir##*/}
        [[ ! -f "$pid_dir/cmdline" ]] && continue
        
        local cmdline=$(tr '\0' ' ' < "$pid_dir/cmdline" 2>/dev/null | head -c 1000)
        local exe=$(readlink -f "$pid_dir/exe" 2>/dev/null)
        local user=$(stat -c '%U' "$pid_dir" 2>/dev/null)
        
        for pattern in "${malicious_patterns[@]}"; do
            if echo "$cmdline$exe" | grep -qiE "$pattern"; then
                add_finding "$section" "CRITICAL" "High" \
                    "Known malicious process pattern detected" \
                    "PID: $pid
User: $user
Executable: $exe
Command: $cmdline
Pattern matched: $pattern" \
                    "This process matches a known malicious pattern. Isolate and investigate immediately." \
                    "T1059,T1059.004"
                break
            fi
        done
    done
}
