# BinaryScan

二进制分析工作台：Go API 和 Vue 前端、异步扫描与反编译 Worker，以及 C / Java / Python 源码检查器。运行环境包含 9 个服务，仅 App 对外开放端口。

## 目录

```text
app/                      # Go 后端、Vue 前端、App 镜像
checkers/                 # C、Java、Python 无状态检查器及各自镜像
deploy/
  docker/                 # Worker Dockerfile、基础镜像版本、开发 Compose 覆盖
  tools/                  # Ghidra / JVM / pycdc / Trivy 工具镜像配方
  delivery/               # 交付包部署模板；demo 为旧源码验真模板
script/
  build-local/            # build.sh / build.ps1 → 根目录 local/
  build-release/          # build.sh / build.ps1 → 根目录 release/
  lib/                    # 共用打包实现及按服务构建辅助脚本
  tools/                  # 工具镜像准备
  ops/                    # 原根目录 Compose 运维、外部数据备份恢复
  tests/                  # 打包测试、smoke、运行回归
  fixtures/               # 测试样例生成
  legacy/                 # 原 binary-deploy / binary-demo 双交付入口
docs/                     # 架构分析与构建部署说明
docker-compose.yml        # 9 服务运行拓扑的唯一来源
.env                      # 构建与原根目录部署配置
local/                    # 生成的本机运行目录，不提交 Git
release/                  # 生成的离线交付目录，不提交 Git
```

`deploy` 保留镜像配方和交付模板；原 `deploy/scripts` 已全部迁入 `script`。核心代码继续归属于 `app` 和 `checkers`，打包不改变业务模块。

## 本地打包

构建机需要 Python 3.10+、Docker（Linux 容器）和 Docker Compose v2。默认构建 `linux/amd64`，首次构建需要联网下载基础镜像、工具、漏洞库与语言依赖。

Windows PowerShell：

```powershell
.\script\build-local\build.ps1
cd local
docker compose up -d --wait
```

Linux / macOS：

```sh
sh script/build-local/build.sh
cd local
docker compose up -d --wait
```

脚本构建 8 个产品镜像并准备 MySQL 镜像，生成 Compose、配置、管理脚本和已初始化的数据目录。`local` 使用构建机 Docker 中的镜像，不额外导出 tar。默认访问 `http://localhost:8080`；若修改了根配置，以包内 `.env` 为准。`local` 和 `release` 新包的初始管理员账号和密码均为 `admin` / `admin123`，首次启动前可修改包内 `.env` 的 `INITIAL_ADMIN_USERNAME` / `INITIAL_ADMIN_PASSWORD`。

## 离线交付

在联网构建机执行：

```powershell
.\script\build-release\build.ps1
```

或：

```sh
sh script/build-release/build.sh
```

把整个 `release/` 目录交给客户。目标机预先安装并启动 Docker、Compose v2，使用 Linux 容器；不需要 Python、Go、Node、Java 或源码。在目标目录中执行：

```powershell
# Windows PowerShell
.\install.ps1
```

```sh
# Linux
sudo sh install.sh
# macOS
sh install.sh
```

安装脚本依次校验交付文件、导入全部 9 个运行镜像、初始化数据权限、启动并等待服务健康。启动禁止拉取镜像及现场构建。Trivy 两个数据库和反编译工具已随最终运行镜像封装。

已构建好镜像时，可对任一打包入口追加 `--skip-build`，只检查和打包本机已有镜像。脚本拒绝覆盖已存在的 `local/` 或 `release/`；重新打包前应先停止旧包服务并将旧目录移到其他位置保留，尤其不要删除已有 `data/`。

完整说明：[构建与离线部署](docs/build-and-deployment.md) · [代码架构及目录设计](docs/architecture.md)。

## 开发与验证

```sh
python -m unittest discover -s script/tests -p "test_*.py" -v
cd app/backend
go test ./...
```

```sh
cd app/frontend
npm ci
npm test
npm run build
```

`script/tests/smoke.sh` 保留原有 `topology`、`contracts`、`live` 检查；运行回归需要已启动的服务和相应测试样例，详见部署说明。

## 二进制与代码比对

在已就绪的二进制任务详情中展开「二进制比对」，选择同一账号下的一个或多个目标任务。每批最多 20 个目标，每个目标都有独立的结果和失败重试入口。字节比对报告匹配区段和两个方向的覆盖率。

展开「IDA 与 Ghidra 代码比对」后，两侧都可以粘贴或上传反汇编指令文本、导入结构化 JSONL，或选择已发布的 Ghidra 项目和单个函数。结构化导出方式见脚本。

- IDA 中选中需要的反汇编范围，或将光标置于函数内，通过「File → Script file」运行 [export-ida-snippet.py](script/tools/export-ida-snippet.py)。
- Ghidra 中将 [ExportPseudoC.java](app/backend/tools/ghidra/ExportPseudoC.java) 加入 Script Manager，选中 Listing 范围或将光标置于函数内，再运行脚本并保存为 .jsonl。

代码比对使用标准化指令的三元序列计算双向覆盖率，并记录匹配函数和入口地址。每个外部片段上限为 2 MiB。完整 Ghidra 项目在分析达到上限时会标注部分覆盖。历史记录与项目导出保存指标和匹配证据。
离线交付中，两份导出脚本都位于 cli 目录。

## 自动上传与告警

操作员可以在工作区的「自动上传」创建可撤销凭据，并将凭据注入 CI 的
`BINARYSCAN_UPLOAD_TOKEN` 密钥。设置 `BINARYSCAN_BASE_URL` 后，在 CI 机器使用 Python 3.10+ 提交文件。

```sh
python3 script/ops/upload-binary.py build/app.elf --wait 120
```

交付包内的路径为 `cli/upload-binary.py`。相同输入和提交参数可重跑并续传。
`--allow-raw` 接收无法自动识别的原始文件，`--mode archive` 创建归档任务，
`--intent` 可用于主动建立独立上传会话。客户端标准输出为 JSON，可供流水线读取任务 ID。

「告警中心」支持按同一组件或整个任务组合组件、许可证和漏洞条件。试运行使用当前任务
已发布的扫描数据。启用规则后，新的扫描结果发布会触发评估，告警保留当时的策略版本。
