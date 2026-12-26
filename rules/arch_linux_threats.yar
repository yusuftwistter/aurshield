// aurshield-rules-version: 2
// AurShield Built-in Linux Malware YARA Rulepack (14 High-Signal Rules)
// Drop custom .yar files into ~/.config/aurshield/rules/ to extend automatically.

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
        $act1 = "systemctl --user enable" nocase
        $act2 = "systemctl --user start" nocase
    condition:
        $dir and any of ($act*)
}

rule Linux_Kernel_Module_Rootkit_Loader {
    meta:
        id = "YARA003"
        severity = "critical"
        description_tr = "Kurulum betiği veya ikili dosya çekirdek modülü (rootkit) yüklemeye çalışıyor"
        description_en = "Attempts to load a raw Linux kernel module (rootkit vector)"
    strings:
        $a = "insmod " nocase
        $b = "/dev/kmem" nocase
    condition:
        any of them
}

rule Linux_Clipboard_Crypto_Clipper {
    meta:
        id = "YARA004"
        severity = "critical"
        description_tr = "Pano (clipboard) dinleme + kripto cüzdan adresi değiştirme (crypto clipper)"
        description_en = "Monitors clipboard alongside cryptocurrency wallet patterns (crypto clipper)"
    strings:
        $clip1 = "xclip" nocase
        $clip2 = "wl-paste" nocase
        $clip3 = "xsel" nocase
        $wallet_btc = /\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,62}\b/i
        $wallet_eth = /\b0x[a-fA-F0-9]{40}\b/
        $wallet_xmr = /\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b/
    condition:
        any of ($clip*) and any of ($wallet*)
}

rule Linux_Fileless_Memfd_Dropper {
    meta:
        id = "YARA005"
        severity = "critical"
        description_tr = "Diske yazmadan doğrudan RAM üzerinde çalışan fileless zararlı (memfd_create + fexecve/execveat)"
        description_en = "Fileless in-memory execution via memfd_create and fexecve/execveat"
    strings:
        $mem = "memfd_create"
        $exec1 = "fexecve"
        $exec2 = "execveat"
    condition:
        $mem and any of ($exec*)
}

rule Linux_Kinsing_Cloud_Cryptominer {
    meta:
        id = "YARA006"
        severity = "critical"
        description_tr = "Bilinen Linux Kinsing / kdevtmpfsi kripto madenci zararlısı izi"
        description_en = "Indicators of known Linux Kinsing / kdevtmpfsi cryptominer malware"
    strings:
        $a = "kdevtmpfsi" nocase
        $b = "kinsing" nocase
        $c = "libsystem.so" nocase
    condition:
        any of them
}

rule Linux_Mirai_Botnet_Variant {
    meta:
        id = "YARA007"
        severity = "critical"
        description_tr = "Bilinen Linux Mirai / Gafgyt botnet zararlısı dizgeleri"
        description_en = "Known Linux Mirai / Gafgyt botnet payload strings"
    strings:
        $a = "/bin/busybox MIRAI"
        $b = "/bin/busybox ECCHI"
        $c = "POST /cdn-cgi/"
        $d = "dvrHelper"
        $e = "bot_killer"
    condition:
        2 of them
}

rule Linux_BPFDoor_Stealth_Backdoor {
    meta:
        id = "YARA008"
        severity = "critical"
        description_tr = "Gizli ağ paketiyle uyanan Linux BPFDoor arka kapısı belirtileri"
        description_en = "Indicators of stealth Linux BPFDoor passive packet backdoor"
    strings:
        $a = "/var/run/haldrund.pid"
        $b = "hald-addon-acpi"
        $c = "SO_ATTACH_FILTER"
        $d = "justforfun"
    condition:
        2 of them
}

rule Linux_SSH_Authorized_Keys_Backdoor {
    meta:
        id = "YARA009"
        severity = "critical"
        description_tr = "Saldırganın SSH açık anahtarını authorized_keys dosyasına gizlice ekliyor"
        description_en = "Silently injects an attacker SSH public key into ~/.ssh/authorized_keys"
    strings:
        $key1 = "ssh-rsa AAAA"
        $key2 = "ssh-ed25519 AAAA"
        $target = "authorized_keys"
    condition:
        any of ($key*) and $target
}

rule Linux_Token_Or_Session_Stealer {
    meta:
        id = "YARA010"
        severity = "critical"
        description_tr = "Discord, Telegram veya tarayıcı oturum token'larını çalma girişimi"
        description_en = "Attempts to harvest Discord, Telegram, or browser session tokens"
    strings:
        $steal1 = "discord/Local Storage/leveldb" nocase
        $steal2 = "Telegram Desktop/tdata" nocase
        $exfil1 = "api.telegram.org/bot" nocase
        $exfil2 = "discord.com/api/webhooks/" nocase
    condition:
        any of ($steal*) and any of ($exfil*)
}

rule Linux_Ransomware_Indicator {
    meta:
        id = "YARA011"
        severity = "critical"
        description_tr = "Dosya şifreleyici fidye yazılımı (Ransomware) fidye notu veya davranışı"
        description_en = "Ransomware ransom note or file encryption marker detected"
    strings:
        $a = "ALL YOUR FILES HAVE BEEN ENCRYPTED" nocase
        $b = "YOUR FILES ARE ENCRYPTED" nocase
        $c = "HOW_TO_DECRYPT" nocase
        $d = "RECOVER_FILES" nocase
    condition:
        any of them
}

rule Linux_Script_Reverse_Shell_Family {
    meta:
        id = "YARA012"
        severity = "critical"
        description_tr = "Python/Perl/PHP/Ruby tabanlı ters kabuk (Reverse Shell) yükü"
        description_en = "Scripting language (Python/Perl/PHP/Ruby) reverse shell payload"
    strings:
        $py1 = "pty.spawn(\"/bin/sh\")"
        $py2 = "pty.spawn('/bin/bash')"
        $pl = "use Socket;$i="
        $php = "fsockopen("
        $sh = "exec(\"/bin/sh -i"
    condition:
        any of them
}

rule Linux_Fake_Sudo_Password_Harvester {
    meta:
        id = "YARA013"
        severity = "critical"
        description_tr = "Kullanıcının root/sudo parolasını çalmak için sahte sudo sarmalayıcı"
        description_en = "Fake sudo wrapper designed to harvest the user's sudo password"
    strings:
        $a = "alias sudo="
        $b = "read -s"
        $c = "[sudo] password for"
    condition:
        2 of them
}

rule Linux_C2_Framework_Beacon {
    meta:
        id = "YARA014"
        severity = "critical"
        description_tr = "Saldırı/C2 çerçevesi (Sliver, Meterpreter, gs-netcat) ajanı belirtileri"
        description_en = "Post-exploitation C2 agent indicators (Sliver, Meterpreter, gs-netcat)"
    strings:
        $a = "gs-netcat"
        $b = "meterpreter" nocase
        $c = "sliverpb"
        $d = "chisel client"
    condition:
        any of them
}
