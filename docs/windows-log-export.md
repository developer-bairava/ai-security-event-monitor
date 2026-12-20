# How to export Windows logon events for this project

The system reads Windows Security log events **4624** (successful logon) and **4625** (failed logon).

## Option 1: PowerShell (recommended)

Open **PowerShell as Administrator** and run:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 2000 |
  ForEach-Object {
    $x = [xml]$_.ToXml(); $d = @{}
    $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{
      TimeCreated    = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
      EventID        = $_.Id
      TargetUserName = $d.TargetUserName
      IpAddress      = $d.IpAddress
      LogonType      = $d.LogonType
    }
  } | Export-Csv windows_security.csv -NoTypeInformation
```

Upload the `windows_security.csv` file that this creates.

## Option 2: Event Viewer

1. Open **Event Viewer** and go to **Windows Logs → Security**.
2. Click **Filter Current Log…** and type `4624,4625` in the Event IDs box.
3. Click **Save Filtered Log File As…** and choose **CSV (Comma Separated)**.

## Notes
- Rows without a network address (for example, local or service logons, where `IpAddress` is `-`) are skipped, because detection works per IP address.
- Times are stored as they appear in the file.
