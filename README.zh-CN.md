# Dify Enterprise RBAC

[English](README.md) · **简体中文**

独立的基于角色的访问控制（RBAC）服务，负责企业版的角色、权限、访问策略及其 HTTP 接口和数据存储。

## 许可与用途限制

**仓库默认许可为 [Apache License 2.0](LICENSE)（开源）。** 允许商业使用、修改、托管和再分发。分发时须附上协议、标明改动、保留适用的声明，并按第 4 条处理 NOTICE。商标使用受第 6 条限制。

**Legacy 条款的范围**见[发布说明](legacy/README.md)。只有 LangGenius 在发布声明中明确指定的版本和文件才适用下列限制。原有的 Apache 2.0 授权继续有效。

**[Dify Enterprise Legacy License v1.0](legacy/LICENSE)（源码可用，Source Available）** 对所涵盖的软件有以下限制。

- **可以**免费用于内部生产环境，包括多租户和多工作区。可私下修改、使用 AI Agent 排障，也可委托服务商收费部署和维护。客户须能撤销服务商权限并保留部署。
- **可以**向客户提供收费应用，例如客服机器人，前提是客户只能使用该应用的功能。免费分发或公开 Fork 时须附协议、保留声明、标明改动，并按相同条款授权所分发的修改。
- **须另获 LangGenius 书面许可**才能销售、出租、收费再许可、捆绑进商业软件，或向第三方提供同等托管平台，包括免费服务、白标服务和提供通用平台能力的 API。未经授权不得声称获得官方背书。

以上为摘要，详见[中文解读](legacy/docs/license.zh-CN.md)和英文协议。单独授权的组件仍按各自条款使用。Legacy 协议本身不承诺技术支持或安全更新，已有服务合同继续有效。

## 项目结构

服务采用 Go 1.26、Kratos v2、Ent、Google Wire 和 Protocol Buffers，按业务、服务和数据层组织。数据库支持 PostgreSQL、MySQL 8.0 及使用 MySQL 协议的 TiDB，运行时还需要 Redis。

```text
.
├── cmd/rbac
│   ├── main.go
│   ├── wire.go
│   └── wire_gen.go
├── pkg/apis
│   ├── common
│   ├── enterprise
│   ├── pagination
│   ├── rbac
│   └── rbac-conf
├── pkg/data
│   ├── data.go
│   ├── err.go
│   ├── rbac
│   └── schemautil
├── pkg/rbac
│   ├── biz
│   ├── data
│   ├── errors
│   ├── server
│   └── service
├── pkg/observability
├── pkg/util
├── test/testdb
├── Makefile
└── go.mod
```

| 目录 | 用途 |
| --- | --- |
| `cmd/rbac` | 服务入口和 Wire 初始化 |
| `pkg/rbac/biz` | 权限判断与业务逻辑 |
| `pkg/rbac/data` | 数据访问和初始化 |
| `pkg/rbac/service`、`pkg/rbac/server` | HTTP 请求映射和 Kratos 服务构建 |
| `pkg/data/rbac` | Ent 模式和生成的客户端 |
| `pkg/apis/rbac`、`pkg/apis/rbac-conf` | API 与配置定义 |
| `pkg/observability` | 日志、指标和链路追踪 |
| `test/testdb` | 数据库测试工具 |

## 配置与启动

在仓库根目录运行命令。Go 模块路径仍为 `github.com/langgenius/rbac`。先检查 [configs/config.yaml](configs/config.yaml)，配置可用的数据库、Redis 和本地认证信息。不要提交真实密钥。

入口 `cmd/rbac/main.go` 从 `-conf` 指定的目录和 `bootstrap.WithEnvSource()` 提供的环境变量加载配置。配置类型见 `pkg/apis/rbac-conf/v1/rbac_conf.proto`。

- `server.http` 和 `server.grpc` 配置监听地址。
- `server.enterprise` 包含服务认证设置，例如 JWT 签名密钥、内部 API 密钥和盐值。独立服务不再使用 `server.dify`。
- `data.db_instance`、`data.enterprise_db` 和 `data.redis` 配置数据库与 Redis。

直接启动或使用 Make，二选一即可。

```bash
go run ./cmd/rbac -conf ./configs
```

```bash
make run CONF=./configs
```

`CONF` 默认为 `./configs`，也可指定其他路径。

```bash
make run CONF=/absolute/path/to/configs
```

## 生成 Ent 和 Protobuf 代码

新增或重命名实体、关系，或修改字段、索引、注解后，请从 `pkg/data/rbac/schema` 重新生成 `pkg/data/rbac/ent`。生成指令位于 `pkg/data/rbac/generate.go`。

```go
//go:generate go run -mod=mod entgo.io/ent/cmd/ent generate --feature sql/upsert ./schema --target ./ent
```

运行 `make ent` 或下列命令。

```bash
go generate ./pkg/data/rbac
```

修改 `pkg/apis` 下的 common、pagination、enterprise、rbac-conf 或 rbac 定义后，运行下列命令。

```bash
make proto
```

确保 PATH 中包含 `protoc`、`protoc-gen-go`、`protoc-gen-go-grpc`、`protoc-gen-go-http`、`protoc-gen-validate` 和 `protoc-gen-openapi`。Makefile 从本地 Kratos 模块的 `third_party` 加载公共依赖，并生成 Go、验证、gRPC、HTTP 和 OpenAPI 文件。

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `make test` | 运行全部测试 |
| `make test-rbac` | 运行 RBAC 业务和入口测试 |
| `make test-mysql` | 使用 MySQL 8.0 运行全部测试 |
| `make build` | 构建 `./rbac`，可用 `BINARY=rbac-server` 指定输出文件名 |
| `make run` | 通过 Go 启动服务 |
| `make lint` | 运行 `go vet` |
| `make tidy` | 整理 Go 模块依赖 |
| `make clean` | 删除构建产物 |

未设置 `TEST_MYSQL_DSN` 时，数据库测试默认使用内存 SQLite。MySQL 测试会为每个用例创建并删除独立的 utf8mb4 数据库。请使用隔离的测试实例。

```bash
TEST_MYSQL_DSN='root:rbac_test_password@tcp(127.0.0.1:3306)/?charset=utf8mb4&parseTime=true&loc=UTC' make test-mysql
```

## 新增权限键

### 1. 确定作用范围

- `workspace.*` 控制工作区功能。
- `app.create_and_management`、`dataset.create_and_management`、`agent.create` 控制创建和管理入口。
- `app.acl.*`、`dataset.acl.*`、`agent.acl.*` 控制资源级访问策略。

### 2. 更新代码

- 在 `pkg/rbac/biz/rbac.go` 新增常量，更新允许列表及需要继承权限的内置角色。网关场景变化时同步调整 `resolveRBACCheckAccessRequest`。
- 在 `pkg/rbac/biz/access_policy.go` 更新校验、内置模板及增删改错误处理。
- 在 `pkg/rbac/errors/errors.go` 添加明确的业务错误码，在 `pkg/rbac/biz/*_test.go` 覆盖校验和默认模板。
- 如需在管理界面显示权限，请同步更新[企业版前端](https://github.com/langgenius/dify-enterprise-public/tree/main/web)的名称和翻译。

### 3. 更新企业数据库

内置角色和策略从数据库读取。请同时检查 `rbac_roles`、`rbac_role_templates`、`rbac_access_policy_templates` 和 `rbac_access_policies`，以覆盖新老租户。以下为连接 PostgreSQL 的示例。

```bash
kubectl exec -n default dify-postgresql-0 -- env PGPASSWORD="<password>" psql -U postgres -d enterprise
```

以下示例向 JSONB 权限数组追加键。执行前请确认目标数据库并备份受影响的行。

```sql
begin;

update rbac_access_policy_templates
set permission_keys = '["dataset.api_key.manage"]'::jsonb || permission_keys
where policy_key = 'dataset.full_access'
  and not (permission_keys ? 'dataset.api_key.manage');

update rbac_access_policies
set permission_keys = '["dataset.api_key.manage"]'::jsonb || permission_keys
where policy_key = 'dataset.full_access'
  and not (permission_keys ? 'dataset.api_key.manage');

commit;
```

重命名时，先更新角色和模板表，再确认现有租户表中没有旧键。

### 4. 验证

运行 `make test-rbac`，核对权限目录、界面文案和数据库记录。网关场景变更后，重启网关和 RBAC，再验证相关请求。

## 提交前检查

```bash
make ent
make test-rbac
make test
make build
```

## 相关仓库

[企业版主仓库](https://github.com/langgenius/dify-enterprise-public) · [Docker Compose](https://github.com/langgenius/dify-enterprise-docker-compose-public) · [Helm](https://github.com/langgenius/dify-enterprise-helm-public)
