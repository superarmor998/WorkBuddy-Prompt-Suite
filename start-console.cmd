@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

where node >nul 2>nul || (
  echo [X] 未检测到 Node.js，请先安装 Node.js 22.5 或更高版本：https://nodejs.org
  pause
  exit /b 1
)

echo 启动控制台（浏览器会自动打开 http://127.0.0.1:7813）...
node client\main.mjs
exit /b 0
