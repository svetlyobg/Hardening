# Shared loader for the EN/BG string tables in Localization\<culture>\<Name>.psd1.
# Dot-source it, then:  $text = Get-HardeningStringTable -Name 'Backup' -Language $Language
# The culture always comes from -Language, never from the Windows display language.

function Get-HardeningStringTable {
    param(
        [Parameter(Mandatory)][string]$Name,
        [ValidateSet('en', 'bg')][string]$Language = 'en'
    )
    $culture = if ($Language -eq 'bg') { 'bg-BG' } else { 'en-US' }
    $table = $null
    Import-LocalizedData -BindingVariable table -BaseDirectory (Join-Path $PSScriptRoot 'Localization') `
        -FileName "$Name.psd1" -UICulture $culture -ErrorAction Stop
    return $table
}
