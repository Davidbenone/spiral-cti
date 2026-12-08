rule Spiral_Sample_Document
{
    strings:
        $marker = "SPIRAL_OFFLINE_SAMPLE_MARKER"
    condition:
        $marker
}
