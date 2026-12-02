# 专供品身份与流向核验

品牌可以给合格门店签发指定商品的线下经营许可，登记单件标签并发货。门店经理签收时必须核对完整清单。柜台人员在当前有效许可和实际库存范围内完成一次线下验用。品牌核查员可以比照人工疑报的观察时间与已发生的验用，也可以按机构和范围导出历史凭据。

项目使用 Python 3.11 的标准库和 SQLite 3.35 或以上。应用只监听 IPv4 回环地址。演示与测试使用合成机构、货品和材料。

## 快速验证

```sh
python3 -m unittest discover -s tests -v
python3 -m compileall -q channelguard tests
python3 -m channelguard demo
```

演示使用临时数据库，通过回环服务办理登录、重新核验、发货、签收、验用和疑报核查，退出后清理临时文件。

## 本机管理和柜台操作

```sh
python3 -m channelguard init
python3 -m channelguard create-key
python3 -m channelguard --help
python3 -m channelguard.terminal --help
```

默认数据库是当前目录的 `channelguard.sqlite3`，验真密钥是 `channelguard.signer`。可用全局参数 `--db` 和 `--key` 选择其他路径。使用 `register` 导入当前系统账户独占的 JSON 名册。名册对象可包含 `organisations` 与 `members`。机构条目提供 `code`、`name`、`kind`。成员条目提供 `code`、`name`、`org`、`role`、`password`。机构类别为 `brand` 或 `store`。品牌岗位包括 `issuer` 和 `auditor`，门店岗位包括 `manager`、`clerk` 和 `auditor`。名册口令至少 12 个 UTF-8 字节。

`serve` 启动回环服务，默认端口 8081。终端使用私有会话文件，它绑定回环端口。依次使用 `login` 和 `recheck` 建立操作会话。敏感办理需要 180 秒内在当前会话重新核验身份。`signout` 结束该会话。系统操作员可以重置人员口令、停用机构或成员，也可以执行 `sweep` 释放到期调拨及待退回库存。

回环 API 接受 JSON POST。`/session` 使用人员编号与口令，`/recheck` 使用 Bearer 会话与口令，`/call` 使用 Bearer 会话与 `action`、`request`、`body`。成功返回 `data`，失败返回 `error.code` 和 `error.message`。一般写操作按经办主体与请求编号保存结果。收到同编号、同正文的重试时返回原结果。验用拒绝也会记录，条件变化后再次验用使用新的请求编号。打印标签由终端的 `print-labels` 保存为私有文件。需要落盘的验用回执和导出凭据分别使用 `confirm-use` 与 `save-evidence`，已存在的目的文件会保留。

| 场景 | 业务操作 |
| --- | --- |
| 许可与标签 | `catalogue` 登记商品，`issue-licence` 签发许可，`stop-licence` 撤销，`register-lot` 登记标签，`hold-lot` 暂停整批 |
| 品牌发货 | `offer-transfer` 预留整箱货品，`receive-transfer` 由目标门店经理签收完整清单，`cancel-transfer` 撤回 |
| 门店退回 | `request-return` 预留未验用货品，`receive-return` 由品牌整箱签收，`cancel-return` 取消 |
| 柜台验用 | `preview-label` 查看当前资格，`use-label` 消耗单件并生成回执 |
| 疑报与回执 | `report-observation` 记录人工观察及材料摘要，`resolve-observation` 保存独立核查结论，`view-receipt` 查阅回执，`export-receipts` 按机构和时间导出 |
| 库存和审计 | `list-stock`、`list-transfers`、`list-returns`、`list-licences`、`blocked-stock`、`expiring-licences`、`view-journal`、`unit-timeline` |

经营窗口以 UTC Unix 秒计，包含开始时刻，截止时刻失效。发货时记录适用许可及机构代次，签收时再次验证。完成签收后才变更持有机构。开始退回后，待退货继续归门店持有，但禁止验用。品牌签收后归还该品牌。暂停或撤销影响之后的经营和在途业务。已经实际完成的验用可以继续离线核对，并显示当前的暂停或撤销状态。

`inspect` 核对数据库完整性、关联、审计链以及商品、货品流转、历史许可和回执的内部一致性。`archive` 生成独占的独立 SQLite 副本。`inspect-archive` 使用原密钥核查副本。`verify` 与 `verify-pack` 分别核对单张凭据和冻结导出。数据库及密钥由本地管理员管理。机构审计员通过应用按参与范围读取结果。

## 代码结构

`service.py` 通过 `store.py` 控制事务和幂等。身份和经营规则位于 `identity.py`、`policy.py`。货品事实分别由 `inventory.py`、`transfer.py`、`returns.py` 和 `checks.py` 管理。人工核查、审计导出和离线对账位于 `evidence.py`、`reportpack.py`、`journal.py`、`reconcile.py` 与 `archive.py`。查询与柜台操作由 `views.py`、`workloads.py`、`wire.py` 和 `terminal.py` 提供。
