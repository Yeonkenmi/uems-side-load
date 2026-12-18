import "pe"
import "hash"

rule fake_libcurl_sideload_dll
{
    meta:
        description = "Fake libcurl.dll used for GUP.exe DLL side-loading (UEMS-themed loader)"
        reference   = "ANALYSIS.md"
        date        = "2026-12-18"
    condition:
        pe.is_dll() and
        pe.number_of_exports == 6 and
        pe.exports("Run") and
        pe.exports("RunElevated") and
        pe.exports("curl_easy_init") and
        pe.exports("curl_easy_perform")
}

rule uems_loader_known_samples
{
    meta:
        description = "Known hashes of the UEMS-themed loader chain"
        reference   = "ANALYSIS.md"
    condition:
        hash.sha256(0, filesize) == "8efdcad1b778799bcdba98979d31631d86079800fbc6fa48027d60119432bd4e" or  // libcurl.dll (fake)
        hash.sha256(0, filesize) == "eaac64c113ebaba1fae924ad1b6239a44c8806bf2b85d8dc11a27ad65a981cc1" or  // GUP.exe (legit loader)
        hash.sha256(0, filesize) == "63b940a5ca084b9d35df314c32283f2c0dce8b484797b76e4200097a045d7aa1" or  // delivery .vhd
        hash.sha256(0, filesize) == "9f17c10bf27bb54db222e234c2f9ea6ba629c40278f320c3136558d79eb630cf" or  // delivery .zip
        hash.sha256(0, filesize) == "c6a47ee0ea8b7c716dace1de86eb2648e1537fe712248f729f88d5c697435abb"     // y.zip (stage-2)
}

rule pdf_named_vhd_in_zip_lure
{
    meta:
        description = "Heuristic: ZIP posing as a PDF that carries a VHD (MOTW bypass lure)"
        reference   = "ANALYSIS.md"
        confidence  = "low"
    strings:
        $zip  = { 50 4B 03 04 }
        $pdf  = "PDF_" ascii
        $vhd  = ".vhd" ascii nocase
    condition:
        $zip at 0 and $pdf and $vhd and filesize < 5MB
}
