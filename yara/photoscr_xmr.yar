/*
    Win32 Photo.scr FTP Website Spreader + XMR Miner Dropper
    --------------------------------------------------------
    Sample : 02ca4397da55b3175aaa1ad2c99981e792f66151.bin
    SHA256 : 807126cbae47c03c99590d081b82d5761e0b9c57a92736fc8516cf41bc564a7d
    Author : Nyx
    Date   : 2026-11-30

    Two rules:
      Win32_PhotoScr_FTP_Spreader_XMRDropper  -> the loader
      Win32_CryptoNight_Miner_VMProtect       -> the embedded payload (unpacked or as a file)
*/

rule Win32_PhotoScr_FTP_Spreader_XMRDropper
{
    meta:
        author       = "Nyx"
        description  = "FTP website iframe injector that drops a VMProtect'd CryptoNight miner"
        date         = "2026-11-30"
        reference    = "analysis/report.md"
        sha256       = "807126cbae47c03c99590d081b82d5761e0b9c57a92736fc8516cf41bc564a7d"
        imphash      = "87e83bda436138fd7844ecd76decc70d"
        family       = "Photo.scr spreader / XMR dropper"

    strings:
        $c2       = "http://hrtests.ru/S.php?ver=24&pc=%s&user=%s&sys=%s&cmd=%s&startup=%s/%s" ascii
        $beacon   = "http://%s/test.html?%d" ascii
        $handshk  = "Sr&w09." ascii
        $iframe   = "<iframe src=Photo.scr width=1 height=1 frameborder=0>" ascii
        $miner_nm = "NsCpuCNMiner32.exe" ascii
        $pool1    = "stratum+tcp://mine.moneropool.com:3336" ascii
        $pool2    = "stratum+tcp://monero.crypto-pool.fr:3333" ascii
        $wallet   = "42n7TTpcpLe8yPPLxgh27xXSBWJnVu9bW8t7GuZXGWt74vryjew2D5EjSSvHBmxNhx8RezfYjv3J7W63bWS8fEgg6tct3yZ" ascii
        $runkey   = "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii
        $regcmd   = "/c reg add" ascii
        $xcopy    = "xcopy /y \"%s\" %%i:\\" ascii
        $drives   = "A B C D E F G H J K L M N O P R S T Q U Y I X V X W Z" ascii
        $ext_dhtm = ".dhtm" ascii
        $ext_shtm = ".shtm" ascii
        $alphabet = "[,.:?&%=@!1234567890/qwertyuiopasdfghjklzxcvbnm" ascii
        $cmdstart = "/c start /b %%TEMP%%\\NsCpuCNMiner32.exe -dbg -1 %s" ascii
        $pdb      = "bitmonero-master\\src\\miner\\Release\\Crypto.pdb" ascii
        $gcc      = "GCC: (tdm-2) 4.8.1" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize < 4MB and
        (
            (6 of ($c2, $beacon, $handshk, $iframe, $miner_nm, $pool1, $pool2,
                   $wallet, $runkey, $regcmd, $xcopy, $drives, $alphabet, $cmdstart))
            or
            ($pdb and $miner_nm and $gcc)
        )
}

rule Win32_CryptoNight_Miner_VMProtect
{
    meta:
        author       = "Nyx"
        description  = "VMProtect-protected CryptoNight (Monero) CPU miner payload"
        date         = "2026-11-30"
        sha256       = "a0eba3fda0d7b22a5d694105ec700df7c7012ddc4ae611c3071ef858e2c69f08"

    strings:
        $pdb     = "bitmonero-master\\src\\miner\\Release\\Crypto.pdb" ascii
        $cn1     = "cryptonight" ascii nocase
        $cn2     = "CryptoNight" ascii
        $vmp     = ".vmp0" ascii
        $vmp2    = ".vmp1" ascii
        $stratum = "stratum+tcp://" ascii

    condition:
        uint16(0) == 0x5A4D and
        ($vmp or $vmp2) and
        (
            $pdb
            or ($cn1 and $stratum)
            or ($cn2 and $stratum)
        )
}
