# Exporte les evenements de connexion Windows (4624 = succes, 4625 = echec)
# des 7 derniers jours vers events.csv.
# A lancer dans PowerShell OUVERT EN ADMINISTRATEUR, sur TON propre PC.
$start = (Get-Date).AddDays(-7)

Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625; StartTime = $start } |
ForEach-Object {
    $xml = [xml]$_.ToXml()
    $d = @{}
    foreach ($n in $xml.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    [PSCustomObject]@{
        time       = $_.TimeCreated.ToString('s')
        event_id   = $_.Id
        user       = $d['TargetUserName']
        ip         = $d['IpAddress']
        logon_type = $d['LogonType']
    }
} | Export-Csv -Path .\events.csv -NoTypeInformation -Encoding UTF8

Write-Host "Export termine : events.csv"
