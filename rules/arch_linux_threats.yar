// aurshield-rules-version: 5
// AurShield Built-in Linux Malware YARA Rulepack (24 High-Signal Rules)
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
        $sus1 = "curl " nocase
        $sus2 = "wget " nocase
        $sus3 = "bash -c" nocase
        $sus4 = "sh -c" nocase
        $sus5 = "base64" nocase
        $sus6 = "/tmp/" nocase
        $sus7 = "/dev/shm/" nocase
        $sus8 = "nohup " nocase
        $sus9 = "python -c" nocase
        $sus10 = "python3 -c" nocase
        $sus11 = "/dev/tcp/" nocase
        $pkg = "/usr/lib/systemd/user" nocase
    condition:
        $dir and any of ($act*) and any of ($sus*) and not $pkg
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
        $py = /pty\.spawn\s*\(\s*["'\[]*\/bin\/(ba|da|z)?sh/i
        $pl = "use Socket;$i="
        $php = "fsockopen("
        $sh = /exec\s*\(\s*["']\/bin\/(ba|da)?sh\s+-i/i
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
        description_tr = "Saldırı/C2 çerçevesi (Sliver, Meterpreter, gs-netcat, Chisel) ajanı belirtileri"
        description_en = "Post-exploitation C2 agent indicators (Sliver, Meterpreter, gs-netcat, Chisel)"
    strings:
        $a = "gs-netcat"
        $b = "meterpreter" nocase
        $c = "sliverpb"
        $d = "chisel client"
    condition:
        any of them
}

rule EICAR_Standard_Test_Signature {
    meta:
        id = "YARA015"
        severity = "critical"
        description_tr = "Standart EICAR antivirüs test imzası tespit edildi"
        description_en = "Standard EICAR antivirus test string matched"
    strings:
        $e1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        $e2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e1 and $e2
}

rule Linux_LD_PRELOAD_Userland_Rootkit {
    meta:
        id = "YARA016"
        severity = "critical"
        description_tr = "LD_PRELOAD / RTLD_NEXT tabanlı kullanıcı-alanı Linux rootkit kütüphanesi"
        description_en = "Userland Linux LD_PRELOAD/RTLD_NEXT rootkit library"
    strings:
        $dl = "dlsym"
        $hook1 = "readdir64"
        $hook2 = "pam_authenticate"
        $hide1 = "/etc/ld.so.preload"
        $hide2 = "MAGIC_GID"
        $hide3 = "hide_pid"
    condition:
        $dl and any of ($hook*) and any of ($hide*)
}

rule Linux_PAM_Backdoor_Tampering {
    meta:
        id = "YARA017"
        severity = "critical"
        description_tr = "Linux PAM kimlik doğrulama arka kapısı / parola çalma girişimi"
        description_en = "Linux PAM authentication backdoor or credential interceptor"
    strings:
        $pam1 = "pam_unix.so"
        $pam2 = "pam_exec.so"
        $act1 = "expose_authtok"
        $act2 = "pam_get_authtok"
        $exfil1 = "/tmp/"
        $exfil2 = "curl "
        $exfil3 = "backdoor" nocase
    condition:
        any of ($pam*) and any of ($act*) and any of ($exfil*)
}

rule Linux_Evdev_Or_X11_Keylogger {
    meta:
        id = "YARA018"
        severity = "high"
        description_tr = "Linux klavye girişlerini gizlice kaydeden tuş kaydedici (Keylogger) belirtisi"
        description_en = "Linux evdev or X11 keylogger input capture indicator"
    strings:
        $dev1 = "/dev/input/event"
        $dev2 = "XRecordEnableContext"
        $dev3 = "pynput.keyboard"
        $dev4 = "evdev.InputDevice"
        $cap1 = "EV_KEY"
        $cap2 = "KeyPress"
        $cap3 = "on_press"
        $cap4 = "keylog" nocase
    condition:
        any of ($dev*) and any of ($cap*)
}

rule Linux_Firefox_And_Crypto_Wallet_Stealer {
    meta:
        id = "YARA019"
        severity = "critical"
        description_tr = "Firefox şifre veritabanı veya çoklu kripto cüzdan hırsızı (Infostealer)"
        description_en = "Firefox password database or multi-wallet cryptocurrency infostealer"
    strings:
        $ff1 = "key4.db"
        $ff2 = "logins.json"
        $w1 = ".electrum"
        $w2 = ".solana"
        $w3 = "Exodus"
        $w4 = ".ssh/id_rsa"
    condition:
        ($ff1 and $ff2) or 3 of ($w*)
}

rule Linux_Python_Obfuscated_Loader {
    meta:
        id = "YARA020"
        severity = "high"
        description_tr = "Gizlenmiş Python bellek yükleyicisi (base64 + zlib/marshal + exec)"
        description_en = "Obfuscated Python in-memory loader (base64 + zlib/marshal + exec)"
    strings:
        $b64 = "b64decode"
        $dec1 = "zlib.decompress"
        $dec2 = "marshal.loads"
        $dec3 = "lzma.decompress"
        $run = /\bexec\s*\(/
    condition:
        $b64 and any of ($dec*) and $run
}

rule Linux_PHP_Webshell_Backdoor {
    meta:
        id = "YARA021"
        severity = "critical"
        description_tr = "Uzaktan komut çalıştıran PHP web kabuğu (Webshell) arka kapısı"
        description_en = "Remote command execution PHP webshell backdoor"
    strings:
        $a = /eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i
        $b = /(system|shell_exec|passthru)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i
        $c = /eval\s*\(\s*base64_decode\s*\(/i
    condition:
        any of them
}

rule Linux_XorDDoS_And_Tsunami_Botnet {
    meta:
        id = "YARA022"
        severity = "critical"
        description_tr = "Bilinen Linux XorDDoS / Tsunami / Kaiten DDoS botnet zararlısı"
        description_en = "Known Linux XorDDoS / Tsunami / Kaiten DDoS botnet malware"
    strings:
        $a = "BB2FA36AAA9541F0"
        $b = "SYNFLOOD"
        $c = "UDPFLOOD"
        $d = "TSUNAMI"
        $e = "/etc/init.d/DbSecuritySpt"
    condition:
        $a or $e or 2 of ($b, $c, $d)
}

rule Linux_PostExploit_Implant_Frameworks {
    meta:
        id = "YARA023"
        severity = "critical"
        description_tr = "Gelişmiş saldırı/sızma çerçevesi (CobaltStrike, Havoc, Mythic/Poseidon, Ligolo) ajanı"
        description_en = "Advanced post-exploitation implant framework indicator (CobaltStrike/Havoc/Mythic/Ligolo)"
    strings:
        $a = "havoc_agent" nocase
        $b = "mythic_agent" nocase
        $c = "ligolo-ng" nocase
        $d = "beacon_linux" nocase
        $e = "cobaltstrike" nocase
    condition:
        any of them
}

rule Linux_Ransomware_Encryption_Loop {
    meta:
        id = "YARA024"
        severity = "critical"
        description_tr = "Toplu dosya şifreleme döngüsü (Fidye yazılımı / Ransomware)"
        description_en = "Bulk user file encryption routine (Ransomware behavior)"
    strings:
        $enc1 = "Fernet("
        $enc2 = "AES.new("
        $enc3 = "openssl enc -aes-256-cbc" nocase
        $walk1 = "os.walk("
        $walk2 = "readdirSync("
        $ext1 = ".encrypted" nocase
        $ext2 = ".locked" nocase
        $ext3 = "README_DECRYPT" nocase
    condition:
        any of ($enc*) and any of ($walk*) and any of ($ext*)
}
