# UTrustBench v2.0 Interactive Web Demo (`web-demo/`)

本目录是 **UTrustBench v2.0 开放标准与评测基准的独立前端展示与交互体验站点**（Apache-2.0 · 厂商中立），与仓库内其他目录（`spec/`、`datasets/`、`utrustbench/`、`leaderboard/`、`tests/`）完全解耦，零构建依赖、零后端依赖，便于各自独立迭代、静态托管（GitHub Pages / OSS / Nginx）或直接拆分发布（例如 `git subtree split --prefix=web-demo`）。

## 目录结构

- `index.html`：UTrustBench v2.0 双核双轨开放标准（四维「八不」主榜 + E1–E6 零惩罚企业副榜）、D1–D6 140 题交互沙盒与共建说明主站
- `docs.html`：标准规范文档、法规对标与 Schema 阅读器
- `app.js` / `dataset.js` / `styles.css`：纯原生静态前端逻辑、基础交互样例集与样式
- `docs/`：标准归档文档与基础 Schema 文件（正式 v2.0 规范见根目录 `spec/utrustbench_v2_standard.md`）
- `serve.sh`：一键本地无缓存预览脚本

## 本地预览

```bash
# 从仓库根目录或 web-demo 目录均可启动（默认端口 42061，按需修改）
bash web-demo/serve.sh 8088 127.0.0.1
# 浏览器打开 http://127.0.0.1:8088/web-demo/
# v2.0 600 题公开排行榜：/leaderboard/v2/index.html
# v1.0 284 题冻结基线榜单：/leaderboard/index.html
```
