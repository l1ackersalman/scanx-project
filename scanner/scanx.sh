#!/bin/bash

export PATH="$PATH:$HOME/go/bin"

# ========================[ SETUP ]========================

# Fix for invalid working directory
if ! pwd &>/dev/null; then
    echo "[!] Current directory is invalid (possibly deleted). Switching to home directory..."
    cd ~ || { echo "[✘] Failed to change to home directory. Exiting."; exit 1; }
fi

# Start timing the script
start_time=$(date +%s)

# Help message
if [[ "$1" == "-h" || "$1" == "--help" ]]; then
    echo "Usage: $0 <domain>"
    exit 0
fi

# Check if domain is provided
if [ -z "$1" ]; then
    echo "Usage: $0 <domain>"
    exit 1
fi

domain=$1
dir_name=$domain

# Check required tools
check_tool() {
    if ! command -v "$1" &>/dev/null; then
        echo "[!] Error: $1 is not installed. Please install it first."
        exit 1
    fi
}

# Optional tools (warn but continue if missing)
check_tool_optional() {
    if ! command -v "$1" &>/dev/null; then
        echo "[!] Warning: $1 is not installed. Skipping."
        return 1
    fi
    return 0
}

# Required tools
for tool in subfinder assetfinder chaos dnsx httpx; do
    check_tool "$tool"
done

# Optional tools
check_tool_optional crt
check_tool_optional figlet

# Handle output directory
if [ -d "$dir_name" ]; then
    echo "[!] Directory $dir_name already exists. Creating a new directory..."
    count=1
    while [ -d "${domain}-$(printf "%02d" $count)" ]; do
        ((count++))
    done
    dir_name="${domain}-$(printf "%02d" $count)"
fi

mkdir -p "$dir_name" || { echo "[✘] Failed to create directory. Exiting."; exit 1; }
cd "$dir_name" || { echo "[✘] Failed to cd into $dir_name. Exiting."; exit 1; }

# Log to file + terminal
exec > >(tee -a "../$dir_name/report.txt") 2>&1

# ========================[ RECON BLOCK ]========================

echo "[✔] Identifying Subdomains of $domain..."

subfinder -d "$domain" -silent > subfinder.txt
echo "[✔] Checking Live domains..."

assetfinder --subs-only "$domain" > assetfinder.txt
echo "[✔] Analyzing Technologies..."

chaos -d "$domain" -key "$CHAOS_API_KEY" -silent > chaos.txt

# Optional: crt.sh certificate transparency
echo "[✔] Collecting Informations..."
if command -v crt &>/dev/null; then
    crt -s "$domain" > crt.txt
else
    echo "[!] crt not available, skipping certificate transparency lookup"
    touch crt.txt
fi
echo "[✔] Deep Scanning..."

# Merge only existing source files
source_files=()
for f in subfinder.txt assetfinder.txt chaos.txt crt.txt; do
    [ -s "$f" ] && source_files+=("$f")
done
if [ ${#source_files[@]} -gt 0 ]; then
    sort -u "${source_files[@]}" > alldomains.txt
else
    echo "[!] No subdomain sources produced results"
    touch alldomains.txt
fi
rm -f subfinder.txt assetfinder.txt chaos.txt crt.txt
echo "[✔] Checking IP & CNAME records..."

dnsx -l alldomains.txt -silent -o live.txt > /dev/null 2>&1
echo "[✔] Final Evalution..."

httpx -sc -title -tech-detect -ip -cname -probe -silent -json -o httpx.json -l live.txt > /dev/null 2>&1

# ========================[ FINISH ]========================

echo "[✔] Scan completed for $domain."  2>/dev/null

end_time=$(date +%s)
elapsed=$((end_time - start_time))

hours=$((elapsed / 3600))
minutes=$(((elapsed % 3600) / 60))

echo -e "\n⏱️  Total Execution Time: ${hours}h ${minutes}m"
