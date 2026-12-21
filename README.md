# PetCare 宠物寄养与健康护理档案管理系统

## 快速启动
1. 双击根目录下的 [start.bat](file:///e:/数据库/PetCare_实训项目/start.bat)，或在项目目录打开终端运行：
   ```powershell
   python backend/app.py
   ```
2. 浏览器访问：`http://127.0.0.1:8000/login.html`

## 演示账号（密码均为 `123456`）
- **门店管理员**：`admin` / `vetmgr`
- **宠物主人**：`owner01` / `owner02` / `owner03` / `owner04`

## 目录结构
- `backend/app.py`：Python 标准库实现的 Web 服务与 REST API（首次运行自动初始化 SQLite 数据库）
- `database/schema_sqlite.sql`：SQLite 建表脚本（4 表、5 外键、6 种约束）
- `database/schema_mysql.sql`：MySQL 8.0 兼容建表脚本
- `database/seed_data.sql`：初始测试数据
- `frontend/`：5 个语义化 HTML 页面 + 统一样式表 + 交互脚本
- `docs/实习报告.md`：严格按《项目综合实训2》模板编写的完整实习报告
