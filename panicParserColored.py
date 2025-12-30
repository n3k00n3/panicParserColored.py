#!/usr/bin/env python3
"""
panicparse.py - Colored parser to logs .ips from iOS/macOS
Based on the script made by PyschoTea: https://gist.github.com/PsychoTea/7ac675e6dda0c1c8eb8feaaa71fb0c88"""

import sys
import json
import re

# =========================
# ANSI Colors
# =========================
class Color:
    RESET   = "\033[0m"
    RED     = "\033[31m"
    GREEN   = "\033[32m"
    YELLOW  = "\033[33m"
    BLUE    = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN    = "\033[36m"
    BOLD    = "\033[1m"


def println(msg, color=Color.RESET):
    print(f"{color}{msg}{Color.RESET}")


# =========================
# Panic line colorizer
# =========================
def colorize_panic_line(line):
    # Panic header
    if line.startswith("panic("):
        return f"{Color.RED}{Color.BOLD}{line}{Color.RESET}"

    # OS / Kernel info
    if line.startswith("OS version") or line.startswith("Kernel version"):
        return f"{Color.CYAN}{line}{Color.RESET}"

    # Kernel slide / bases
    if line.strip().startswith("Kernel slide") or line.strip().startswith("Kernel text base"):
        return f"{Color.YELLOW}{line}{Color.RESET}"

    # Backtrace lines
    if line.strip().startswith("lr:"):
        return f"{Color.YELLOW}{line}{Color.RESET}"

    # Core info
    if line.startswith("CORE"):
        return f"{Color.MAGENTA}{line}{Color.RESET}"

    # Panicked task / thread
    if "Panicked task" in line or "Panicked thread" in line:
        return f"{Color.RED}{Color.BOLD}{line}{Color.RESET}"

    # Highlight kernel addresses
    line = re.sub(
        r"(0xfffffff[0-9a-fA-F]+)",
        f"{Color.BLUE}\\1{Color.RESET}",
        line
    )

    return line


# =========================
# Main
# =========================
if len(sys.argv) < 2:
    println("Usage: panicParserColor.py <panic_log.ips>", Color.RED)
    sys.exit(1)

file_path = sys.argv[1]

println(f" Opening File: {file_path}", Color.CYAN)

with open(file_path, "r", errors="ignore") as f:
    file_data = f.read()

# Panic JSON começa após o primeiro bloco
panic_json = file_data[file_data.find('}') + 2:]

try:
    obj = json.loads(panic_json)
except json.JSONDecodeError as e:
    println("Error decoding JSON from panic log.", Color.RED)
    println(str(e), Color.RED)
    sys.exit(1)

panic_string = obj.get("panicString", "")
panic_string = panic_string.rstrip()

# =========================
# Kernel slide
# =========================
slide_match = re.search(r"Kernel slide:\s*(0x[0-9a-fA-F]+)", panic_string)
kernel_slide = 0

if slide_match:
    kernel_slide = int(slide_match.group(1), 16)
    println(f"🔧 Kernel slide detected: {slide_match.group(1)}", Color.YELLOW)
else:
    println("Kernel slide not detected", Color.YELLOW)

# =========================
# Adjust LR addresses
# =========================
lr_matches = re.findall(r"(lr:\s+)(0xfffffff[0-9a-fA-F]+)", panic_string)

if lr_matches:
    println(f"🔍 Found {len(lr_matches)} values lr to adjust", Color.GREEN)

    for prefix, addr in lr_matches:
        original = int(addr, 16)
        adjusted = original - kernel_slide
        panic_string = panic_string.replace(addr, hex(adjusted))
        println(
            f"  {Color.MAGENTA}{addr}{Color.RESET} → "
            f"{Color.BLUE}{hex(adjusted)}{Color.RESET}"
        )
else:
    println("No lr address found.", Color.YELLOW)

# =========================
# Print panic log (colored)
# =========================
println("\nPANIC STRING (adjusted):\n", Color.GREEN)

for line in panic_string.splitlines():
    print(colorize_panic_line(line))

