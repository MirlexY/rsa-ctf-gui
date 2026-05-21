#!/usr/bin/env bash
# RSA CTF GUI — Kurulum Scripti (Kali Linux / Parrot OS)
# Installation Script for Kali Linux / Parrot OS
set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[-]${NC} $1"; exit 1; }

echo -e "${GREEN}"
echo "╔══════════════════════════════════════════╗"
echo "║       RSA CTF GUI v2 — Installer         ║"
echo "║       github.com/MirlexY/rsa-ctf-gui     ║"
echo "╚══════════════════════════════════════════╝"
echo -e "${NC}"

# ── Python check ────────────────────────────────────────────────────
if ! command -v python3 &>/dev/null; then
    error "Python 3 is required but not found. Install with: sudo apt install python3"
fi
PYVER=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
info "Python $PYVER found"

# ── pip check ───────────────────────────────────────────────────────
if ! command -v pip3 &>/dev/null; then
    warn "pip3 not found — installing..."
    sudo apt-get install -y python3-pip
fi

# ── System dependencies (for gmpy2 and PyQt5) ───────────────────────
info "Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y \
    python3-pyqt5 \
    libgmp-dev \
    libmpfr-dev \
    libmpc-dev \
    python3-gmpy2 \
    2>/dev/null || warn "Some system packages may have failed — continuing..."

# ── Python dependencies ──────────────────────────────────────────────
info "Installing Python dependencies..."
pip3 install --user -r requirements.txt

# ── Desktop shortcut ─────────────────────────────────────────────────
DESKTOP_DIR="$HOME/Desktop"
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ -d "$DESKTOP_DIR" ]; then
    sed "s|Exec=python3 .*rsa_ctf_gui.py|Exec=python3 $INSTALL_DIR/rsa_ctf_gui.py|g" \
        "$INSTALL_DIR/RSA-CTF-Solver.desktop" > "$DESKTOP_DIR/RSA-CTF-Solver.desktop"
    chmod +x "$DESKTOP_DIR/RSA-CTF-Solver.desktop"
    info "Desktop shortcut created at $DESKTOP_DIR/RSA-CTF-Solver.desktop"
fi

# ── Optional: RsaCtfTool ─────────────────────────────────────────────
echo ""
warn "Optional: RsaCtfTool extends this tool with 50+ additional attacks."
read -rp "Install RsaCtfTool? (recommended) [Y/n]: " INSTALL_RSACTF
INSTALL_RSACTF="${INSTALL_RSACTF:-Y}"

if [[ "$INSTALL_RSACTF" =~ ^[Yy]$ ]]; then
    if command -v RsaCtfTool &>/dev/null || [ -f "$HOME/.local/bin/RsaCtfTool" ]; then
        info "RsaCtfTool already installed — skipping."
    else
        info "Installing RsaCtfTool..."
        pip3 install --user rsactftool 2>/dev/null || {
            warn "pip install failed — trying from source..."
            git clone https://github.com/RsaCtfTool/RsaCtfTool.git "$HOME/RsaCtfTool" 2>/dev/null || true
            if [ -f "$HOME/RsaCtfTool/RsaCtfTool.py" ]; then
                pip3 install --user -r "$HOME/RsaCtfTool/requirements.txt"
                ln -sf "$HOME/RsaCtfTool/RsaCtfTool.py" "$HOME/.local/bin/RsaCtfTool"
                chmod +x "$HOME/.local/bin/RsaCtfTool"
                info "RsaCtfTool installed at $HOME/.local/bin/RsaCtfTool"
            else
                warn "RsaCtfTool could not be installed automatically."
                warn "See: https://github.com/RsaCtfTool/RsaCtfTool"
            fi
        }
    fi
fi

echo ""
info "Installation complete!"
info "Run the tool with: python3 $INSTALL_DIR/rsa_ctf_gui.py"
echo ""
