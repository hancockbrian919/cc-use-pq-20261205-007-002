# 展区 DNS 解析台

展览访客与工作人员可使用同一个服务名称，但从各自分区取得符合权限的地址。网络管理员为每个解析台签发有明确生效时间的服务目录。会场值班员可以先预置和预览，再凭当前版本确认切换。解析台仅回答本机配置的展区名称，没有递归或上游转发。

## 本机运行

需要 Node.js 22.23.4 与 npm 10.9.9。使用 Node 内置的 SQLite、密码库和 socket 模块。UDP 和 TCP 监听共享同一回环端口。监听器由运维配置到一个固定分区，查询自身不能切换分区。两个监听器都在回环地址时，同一个本机账户可以选择端口。实际接入应由部署方根据网络隔离将每个分区送入对应监听器。

```sh
npm test
npm run build
npm run acceptance
```

业务验收生成两座合成解析台的 Ed25519 签名及临时数据库，通过真实 DNS 查询比较两个分区，办理版本切换、重启、退场、预览和事后对账。端口使用关闭时可回收的随机本机端口。

## 策略文件

每个解析台的 SQLite 文件在首次打开时绑定解析台名与 Ed25519 公钥指纹。公钥使用 PEM，签发私钥应在管理端保护。策略 `version` 为 1，`station` 对应解析台名，`serial` 为正整数，`notBefore` 和 `notAfter` 为 UTC 毫秒。有效期至多十四天。时间窗口包含起点，排除终点。

`profiles` 至多 32 项。每项含 `id` 与 `zones`。一个分区允许的后缀位于 `event.test`，后缀边界按完整标签匹配。`records` 每项指定 `name`、`profile`、`ttl`、`startsAt`、`endsAt` 和 `addresses`。记录的窗口须在策略窗口内，名称须属于其分区。每个分区同名至多一条记录，每条可有 1 至 24 个 IPv4 地址，TTL 为 1 至 300 秒。相同名称允许在两个授权分区取得不同地址。签发会归一化列表顺序后签名，输出由 `document` 和 `signature` 构成。

```json
{
  "version": 1,
  "station": "gallery",
  "serial": 1,
  "notBefore": 1796500000000,
  "notAfter": 1796503600000,
  "profiles": [{"id":"visitor","zones":["public.event.test"]}],
  "records": [
    {"name":"schedule.public.event.test","profile":"visitor","ttl":30,
     "startsAt":1796500000000,"endsAt":1796503600000,"addresses":["192.0.2.8"]}
  ]
}
```

使用自己的演练时间和机构生成的 Ed25519 密钥。签发输出可保存为文件。控制命令使用本地文件访问权限，可以在监听程序继续服务时调用。

```sh
node ops/cli.js sign --input policy.json --private-key signer-private.pem > signed.json
node ops/cli.js stage --database gallery.sqlite --station gallery --public-key signer-public.pem --input signed.json
node ops/cli.js activate --database gallery.sqlite --station gallery --public-key signer-public.pem --serial 1 --expects none
node ops/cli.js serve --database gallery.sqlite --station gallery --public-key signer-public.pem --listen visitor:8053
node ops/cli.js query --port 8053 --name schedule.public.event.test
```

## 切换、查询和退场

- `stage` 校验签名、解析台名、策略范围和序号，然后保存候选。再次上传同一文件可查到原答复。同序号换文件会失败，小于已接收水位的未知序号也会失败。
- `preview --at <UTC毫秒>` 对照当前和候选版本，列出授权后缀及目录变化、候选在该时刻可否生效，以及可能中断的名称和地址。预览不提交状态。
- `activate --serial <候选> --expects <当前或none>` 只在候选有效窗口内生效，要求当前版本仍和操作时的预期一致。值班员可以重试已成功的同一请求。旧版只留历史，无法重新激活。
- `withdraw --serial <当前> --reason <原因>` 撤下当前策略。原因可用 `operator-stop`、`event-ended` 或 `configuration-error`。到期也停止服务，首次观察到到期时会持久登记。新查询无法用旧版本回退。已发出的 DNS 缓存应由客户端按 TTL 失效，撤回无法远程删除客户端持有的回答。
- `status` 给出当前和候选的摘要和状态，`revision --serial <序号>` 给出历史版本及其活动。 `explain --profile <分区> --name <名称>` 给本地运维解释该查询的授权后缀和记录窗口，`changes --after <事件号> --limit <数量>` 按事件顺序翻页。
- `counters --from <UTC毫秒> --through <UTC毫秒>` 查询最近 72 小时内按分钟、策略代、分区、传输和解析决定聚合的计数。可选 `--profile`。统计不含查询名称与客户端地址，按批提交。宕机可能丢失尚未提交的计数。 `audit` 校验持久策略签名及其生命周期记录，出现不一致时返回非零退出。
- 业务判断依赖解析台的可信本机时间。运行期间或相对上一次持久策略变化发现时间回拨时，会返回服务不可用。没有观察到的回拨无法从离线数据库独立推定。

DNS 查询使用 IN 类，支持 A 地址记录。授权范围内不存在当前记录时返回 NXDOMAIN。记录存在而类型不适用时返回空成功。越界或分区未启用时返回 REFUSED。没有有效策略时返回 SERVFAIL。UDP 使用 512 字节预算或合法 EDNS 预算，最大 1232 字节，超出时保留完整问题并设置截断位，客户端可通过 TCP 取得完整地址集。`query` 默认自动重试，也可用 `--transport` 指定传输。

## 紧急停用与受管导航终端缓存

紧急停用是一项与策略生命周期分开的持久事实，不是新的版本，也不是 `withdraw`。它只点名已发出的某个版本、某个分区、某个服务，以及该版本实际发布过的地址；它不会关闭整个分区或解析台，普通 DNS 客户仍按原协议查询未受影响的名称。

### 停用通知

签名对象 `version` 为 1，字段为 `station`、`serial`（通知自己的序号，与策略序号无关）、`baseSerial` 和 `baseDigest`（被停用的已发出版本及其摘要）、`issuedAt`、`suspends` 与 `replacement`。`suspends` 每项含 `profile`、`service`、`name`、`addresses` 和 `expectedTtl`，指名哪些地址不再可用于该服务；`addresses` 必须是被停用版本真实发布过的地址，否则拒绝。`replacement` 可为 `null`，或给出同一名称在签名窗口内 `startsAt`/`endsAt` 生效的替代地址；替代地址不会自动让旧缓存重新可用。`signLease` 使用同一把 Ed25519 签发密钥，域为 `exhibit-station.lease.v1`，与策略签名域分开。

```sh
# 解析台按已发出版本起草，值班员在管理端签名，再发布
node ops/cli.js notice-draft --database gallery.sqlite --station gallery \
  --public-key signer-public.pem --base-serial 1 --serial 700 --input notice-body.json > draft.json
node ops/cli.js sign --kind notice --input draft.json --private-key signer-private.pem > notice.json
node ops/cli.js notice-publish --database gallery.sqlite --station gallery \
  --public-key signer-public.pem --input notice.json
node ops/cli.js notice-list ...       # 已接收通知及其完整性
node ops/cli.js notice-current ...    # 当前生效的通知及其确切范围
```

`notice-publish` 校验签名、解析台名、`baseSerial`/`baseDigest` 与被停用版本一致、`issuedAt` 落在该版本有效窗口内且不晚于本机时间，并校验每个被点名地址确实出现在该版本中。重复上传同一通知返回原答复；同序号换内容失败。通知持久保存在独立表，不与 `changes` 生命周期混同，`audit` 因此不把它当作撤场。解析台一旦持有通知就不再重新发布被停用地址；同一名称的其它地址、其它分区和其它服务照常回答。`explain` 把**原解析**（`selection`）与**随后可用性**（`emergency` 及实际 `response`）分开给出。

### 受管导航终端

受管终端使用独立的本机数据库，只保存它实际观察到的回答与收到的签名通知；它不是权威，也不代表普通 DNS 客户。每条观察记录解析台名、版本、分区、名称、观察时刻、地址集合和 TTL。

```sh
node ops/cli.js terminal-observe --terminal-database nav.sqlite --terminal navigator \
  --station gallery --public-key signer-public.pem --input observation.json
node ops/cli.js terminal-use --terminal-database nav.sqlite --terminal navigator \
  --station gallery --public-key signer-public.pem --revision 1 --profile visitor --name schedule.public.event.test
node ops/cli.js terminal-notice --terminal-database nav.sqlite --terminal navigator \
  --station gallery --public-key signer-public.pem --input notice.json
node ops/cli.js terminal-basis ...    # 该缓存当前依赖的观察、通知和判定
node ops/cli.js terminal-cache ...    # 缓存条目及其是否已被通知撤回
```

终端每次真正使用地址前调用 `terminal-use` 重新核对自己持有的依据：观察的 TTL 窗口、被停用版本及其之后收到的通知、以及本机时钟不得低于已持久记录的时刻。已获知停用后，该地址即使再次被观察到、重启或把本地时钟拨回，也不会重新进入可用状态；通知只覆盖其点名的版本与地址，不会让终端推断别的分区也已退出，也不会把其它缓存服务一并停用。未被停用版本覆盖的新版本或不同地址，作为新的观察单独判定。

`npm run emergency` 用合成时间与真实 DNS 查询演示：在线观察、管理链路中断期间收到通知、重连后核对确切范围、旧缓存状态与后来获准的替代地址分开尝试，以及无关服务在原 TTL 内仍可用。
