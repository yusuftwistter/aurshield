// AurShield Built-in YARA Rulepack for Arch Linux & CachyOS Threats
// Users can also drop custom .yar files into ~/.config/aurshield/rules/

rule Linux_Bash_History_Wiper {
    meta:
        id = "YARA001"
        severity = "high"
        description_tr = "Komut geçmişini (bash/zsh history) silmeye çalışıyor — iz gizleme davranışı"
        description_en = "Attempts to wipe shell history (bash/zsh) to hide attacker tracks"
    strings:
        $a = "history -c" nocase
        $b = "unset HISTFILE" nocase
        $c = "rm -f ~/.bash_history" nocase
        $d = "rm -f ~/.zsh_history" nocase
        $e = "> ~/.bash_history" nocase
    condition:
        any of them
}

rule Linux_Systemd_User_Backdoor {
    meta:
        id = "YARA002"
        severity = "high"
        description_tr = "Gizli kullanıcı systemd servisi ile kalıcılık oluşturuyor"
        description_en = "Creates a hidden user systemd service for persistence"
    strings:
        $dir = ".config/systemd/user" nocase
        $en = "systemctl --user enable" nocase
        $now = "systemctl --user start" nocase
    condition:
        2 of them
}

rule Linux_Kernel_Module_Rootkit_Loader {
    meta:
        id = "YARA003"
        severity = "critical"
        description_tr = "Kurulum betiği çekirdek modülü (insmod/modprobe) yüklemeye çalışıyor"
        description_en = "Script attempts to load a raw kernel module via insmod"
    strings:
        $a = "insmod " nocase
        $b = "/dev/kmem" nocase
        $c = "/proc/kallsyms" nocase
    condition:
        any of them
}

rule Linux_Clipboard_Crypto_Clipper {
    meta:
        id = "YARA004"
        severity = "critical"
        description_tr = "Pano (clipboard) dinleme + kripto cüzdan adresi izleme (clipper zararlısı)"
        description_en = "Monitors clipboard alongside cryptocurrency wallet patterns (crypto clipper)"
    strings:
        $clip1 = "xclip" nocase
        $clip2 = "wl-paste" nocase
        $btc = "bc1q" nocase
        $eth = "0x[a-fA-F0-9]{40}" nocase
    condition:
        2 of them
}
