param(
  [ValidateSet('up','down','ps','logs','agent','setup-kibana','verify','stats')]
  [string]$Action = 'ps',
  [string]$Service = ''
)

$ErrorActionPreference = 'Stop'
$wslDir = '/mnt/c/Users/Josua/Desktop/NexusBountyAgent/purple-team-lab'

switch ($Action) {
  'up' {
    # Ensure WSL2 stays awake while the Docker SIEM stack is running (prevents WSL2 8s idle shutdown)
    $existing = Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'sleep infinity' }
    if (-not $existing) {
      Start-Process -WindowStyle Hidden -FilePath 'wsl.exe' -ArgumentList '-d','Ubuntu','--','sleep','infinity'
    }
    wsl -d Ubuntu -u root -- bash -lc "sysctl -w vm.max_map_count=262144 >/dev/null; cd $wslDir && docker compose up -d --build && docker compose ps"
  }
  'down' {
    wsl -d Ubuntu -u root -- bash -lc "cd $wslDir && docker compose down"
    Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'sleep infinity' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  }
  'ps' {
    wsl -d Ubuntu -u root -- bash -lc "cd $wslDir && docker compose ps"
  }
  'logs' {
    $svc = if ($Service) { $Service } else { '' }
    wsl -d Ubuntu -u root -- bash -lc "cd $wslDir && docker compose logs --tail=60 $svc"
  }
  'agent' {
    wsl -d Ubuntu -u root -- bash -lc "docker exec purple-wazuh-manager /var/ossec/bin/agent_control -l"
  }
  'stats' {
    wsl -d Ubuntu -u root -- bash -lc "docker stats --no-stream --format 'table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}'"
  }
  'setup-kibana' {
    node (Join-Path $PSScriptRoot 'scripts\setup-kibana.js')
  }
  'verify' {
    node (Join-Path $PSScriptRoot 'scripts\verify-pipeline.js')
  }
}
