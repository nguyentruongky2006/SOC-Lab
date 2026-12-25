@echo off
title SOC-Lab
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\00-Run-All.ps1"
pause
