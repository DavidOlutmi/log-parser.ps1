# ============================================
# Windows Event Log Parser & Alert Tool
# Author: David Olutimi
# Description: Monitors Security Event Logs,
# flags suspicious activity, assigns severity,
# exports report and emails on threshold breach
# ============================================
 
# ---------------- CLASS ----------------
 
class LogEvent {
    [datetime]$Time
    [int]$EventID
    [string]$Level
    [string]$Message
    [int]$Priority
    [bool]$Escalated
    [string]$EscalationReason
 
    LogEvent($event) {
        $this.Time             = $event.TimeCreated
        $this.EventID          = $event.Id
        $this.Level            = $event.LevelDisplayName
        $this.Message          = $event.Message
        $this.Priority         = 0
        $this.Escalated        = $false
        $this.EscalationReason = ""
 
        $this.CalculatePriority()
    }
 
    [void]CalculatePriority() {
 
        # --- Severity ---
        if ($this.Level -eq "Critical") {
            $this.Priority += 100
        }
        elseif ($this.Level -eq "Error") {
            $this.Priority += 70
        }
        elseif ($this.Level -eq "Warning") {
            $this.Priority += 40
        }
        else {
            $this.Priority += 10
        }
 
        # --- Event ID rules ---
        switch ($this.EventID) {
            4625 { $this.Priority += 50 }   # Failed login
            4624 { $this.Priority += 20 }   # Successful login
            4672 { $this.Priority += 80 }   # Admin privileges
            7045 { $this.Priority += 60 }   # Service installation
            4648 { $this.Priority += 60 }   # Explicit credentials used
            1102 { $this.Priority += 100 }  # Log cleared
        }
    }
}
 
# ---------------- CONFIG ----------------
 
if (-not (Test-Path ".\config.ps1")) {
    throw "Missing config.ps1 - please create it with EmailFrom, EmailTo, AppPassword, SmtpServer, SmtpPort, and Threshold defined."
}
 
. .\config.ps1
 
# ---------------- GET LOGS ----------------
 
$events = Get-WinEvent -LogName Security -MaxEvents 50
 
$logObjects = foreach ($e in $events) {
    [LogEvent]::new($e)
}
 
# ---------------- FREQUENCY RULE ----------------
 
$failedLogins = @($logObjects | Where-Object { $_.EventID -eq 4625 })
 
if ($failedLogins.Count -gt 5) {
    foreach ($log in $failedLogins) {
        $log.Priority         += 50
        $log.Escalated         = $true
        $log.EscalationReason  = "BruteForceThresholdExceeded"
    }
}
 
# ---------------- RISK SCORE ----------------
 
[int]$riskScore = 0
 
foreach ($log in $logObjects) {
    switch ($log.EventID) {
        4625 { $riskScore += 10 }
        4672 { $riskScore += 20 }
        1102 { $riskScore += 50 }
    }
}
 
# ---------------- ESCALATED EVENTS ----------------
 
$escalatedEvents = @($logObjects | Where-Object { $_.Escalated -eq $true })
 
$shouldAlert = ($riskScore -ge $Threshold) -or ($escalatedEvents.Count -gt 0)
 
if ($shouldAlert) {
    Write-Host "ALERT: Risk threshold exceeded. RiskScore = $riskScore | Escalated Events = $($escalatedEvents.Count)" -ForegroundColor Yellow
}
 
# -------------- ATTACK DETECTION WINDOW --------------
 
$window = (Get-Date).AddMinutes(-2)
 
$incidentEvents     = $logObjects | Where-Object { $_.Time -ge $window }
$recentFailedLogins = $incidentEvents | Where-Object { $_.EventID -eq 4625 }
$count              = $recentFailedLogins.Count
 
# ---------------- INCIDENT OBJECT ----------------
 
$incident = [PSCustomObject]@{
    Type      = "Unknown"
    RiskScore = 0
    Events    = $incidentEvents
    TimeStart = ($incidentEvents | Select-Object -First 1).Time
    TimeEnd   = ($incidentEvents | Select-Object -Last 1).Time
}
 
# ---------------- INCIDENT RISK SCORING ----------------
 
foreach ($log in $incidentEvents) {
    switch ($log.EventID) {
        4625 { $incident.RiskScore += 10 }
        4624 { $incident.RiskScore += 5  }
        4672 { $incident.RiskScore += 20 }
        4648 { $incident.RiskScore += 20 }
        7045 { $incident.RiskScore += 30 }
        1102 { $incident.RiskScore += 100 }
    }
}
 
# ---------------- CORRELATION RULES ----------------
 
$successLogin = ($incidentEvents | Where-Object EventID -eq 4624).Count
$privEsc      = ($incidentEvents | Where-Object EventID -eq 4672).Count
$logCleared   = ($incidentEvents | Where-Object EventID -eq 1102).Count
$credUse      = ($incidentEvents | Where-Object EventID -eq 4648).Count
 
# Rules evaluated in order of severity — last match wins
# so higher severity types correctly overwrite lower ones
 
if ($credUse -ge 1 -and $count -ge 1) {
    $incident.Type = "CredentialAbuse"
    $incident.RiskScore += 40
}
 
if ($count -ge 5) {
    $incident.Type = "BruteForce"
    $incident.RiskScore += 50
}
 
if ($count -ge 3 -and $successLogin -ge 1) {
    $incident.Type = "CredentialCompromise"
    $incident.RiskScore += 70
}
 
if ($privEsc -ge 1) {
    $incident.Type = "PrivilegeEscalation"
    $incident.RiskScore += 80
}
 
if ($logCleared -ge 1) {
    $incident.Type = "AntiForensics"
    $incident.RiskScore += 100
}
 
# ---------------- ALERT THRESHOLD ----------------
 
$shouldAlert = $incident.RiskScore -ge $Threshold
 
# ---------------- EXPORT REPORT ----------------
 
$reportPath = ".\SecurityReport_$(Get-Date -Format 'yyyy-MM-dd_HH-mm').csv"
 
$logObjects |
    Select-Object Time, EventID, Level, Priority, Escalated, EscalationReason |
    Sort-Object Priority -Descending |
    Export-Csv -Path $reportPath -NoTypeInformation
 
Write-Host "Report saved: $reportPath" -ForegroundColor Cyan
 
# ---------------- EMAIL ALERT ----------------
 
if ($shouldAlert) {
 
    $subject = "SECURITY INCIDENT: $($incident.Type)"
 
    $body = @"
SECURITY INCIDENT REPORT
=========================
Type:       $($incident.Type)
Risk Score: $($incident.RiskScore)
 
Time Window:
  Start: $($incident.TimeStart)
  End:   $($incident.TimeEnd)
 
Event Summary:
$( $incident.Events | Select-Object Time, EventID, Level | Format-Table | Out-String )
 
Total Events in Window : $($incident.Events.Count)
Escalated Events       : $($escalatedEvents.Count)
 
Full report attached as CSV.
 
ACTION REQUIRED: Investigate immediately.
"@
 
    $securePass = ConvertTo-SecureString $AppPassword -AsPlainText -Force
    $cred       = New-Object System.Management.Automation.PSCredential ($EmailFrom, $securePass)
 
    try {
        Send-MailMessage `
            -From       $EmailFrom `
            -To         $EmailTo `
            -Subject    $subject `
            -Body       $body `
            -Attachments $reportPath `
            -SmtpServer $SmtpServer `
            -Port       $SmtpPort `
            -UseSsl `
            -Credential $cred
 
        Write-Host "Incident email sent: $($incident.Type)" -ForegroundColor Green
        Write-Host "Risk Score: $($incident.RiskScore)"     -ForegroundColor Green
    }
    catch {
        Write-Host "Failed to send incident email" -ForegroundColor Red
        Write-Host $_.Exception.Message            -ForegroundColor Red
    }
}
else {
    Write-Host "No alert triggered. Incident risk score: $($incident.RiskScore) / Threshold: $Threshold" -ForegroundColor Green
}
