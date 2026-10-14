@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\payload\guest-run.ps1 > C:\payload\guest-run.log 2>&1
