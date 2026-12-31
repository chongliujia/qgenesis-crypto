# 非敏感数据参考向量

## Chapter 001–002　整数与掩码

下表记录迁移前的参考实现。输入和结果为十进制文本，ASCII 空格分隔，LF 换行。
两份文件来自本项目的旧验证器，属于回归数据，不是标准认证向量。

| 数据 | 来源 | 格式 |
| --- | --- | --- |
| `math.txt` | CPython 3.14.4，原 `tests/reference.py`，固定种子 20261211 | `a b q sum x signed_q norm`，共 7,028 行 |
| `masks.txt` | 同版本，原 `tests/bitops_reference.py` | 索引 0 到 63 对应的 2 的幂，每行一个 |

数学向量按 1、2、5、17、3329、8380417、2⁶⁴−1 分组。每组先取 4 个边界样本，
再取 1,000 个伪随机样本。`sum` 是数学整数和对 q 的规范余数，
`signed_q` 为 q 与 2⁶³−1 中的较小值，`norm` 为 x 对该正模数的规范余数。

迁移时原始脚本的 SHA-256 分别为
`170948a22f02a6f17cca1713ac4632b6481a5796d3e512b94815c50dbc0c5849` 和
`051cc1edeed84e63e2f233e9bb7765adc2fe5726a2a4d33fdf6cdb72d6036742`。
[SHA256SUMS](SHA256SUMS) 固定了导出的文件内容。工具不会自动刷新这些数据。

## Chapter 003　汉明距离

[`hamming.txt`](hamming.txt) 的 24 个期望距离来自[第三章 §2 的公开表格](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-003/#135-离-128-有多远)。
每行按顺序存放 3 字节消息、32 字节 SHA3-256 摘要和相对原摘要的汉明距离。
前两列是小写十六进制，末列是十进制，列间用一个 ASCII 空格分隔，行末为 LF。

每次从无换行的 ASCII `abc` 重新开始，按消息的字节顺序，每字节依次翻转
bit 0 到 bit 7。摘要由 OpenSSL 3.5.9 的 `openssl dgst -sha3-256 -binary`
从实际的三个字节计算，未使用本库生成。第 17 行对应 `616262`（`abb`），距离为 135。
原消息的摘要沿用[第三章测试](../internal/hamming.rs)中的固定值。

导入时将表格按三行、每行八个十进制数、单个 ASCII 空格和末尾 LF 保存，
其 SHA-256 为 `34be23b51de0492def11470ca08f4bf2558695bed955a0adc88788e471d3adfe`。
完整向量文件的摘要见 [SHA256SUMS](SHA256SUMS)。测试离线核对行序、输入和距离，
不执行哈希算法。

## Chapter 003　SHAKE256 状态与输出

[`shake256-1600.txt`](shake256-1600.txt) 对应 P03，取自
[NIST 的 1,600 位消息样本](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/SHAKE256_Msg1600.pdf)。
输入为 200 个 `a3` 字节。原始 PDF 的 SHA-256 为
`f4226f5c72914e5d2b331812c5973d8d685c8af1ccb97c2a3a2fd1c02fd173d1`。

前五行各含两个 200 字节字段。按 PDF 出现顺序逐次配对 `Xor'd state (in bytes)`
和 `After Permutation`，前两行用于吸收，后三行用于继续挤出。第六行取自
第 186 页的 `Output val is`，共 512 字节。保留字节顺序，去掉字段内空白，
转为小写十六进制，字段之间用一个 ASCII 空格，行末为 LF。

导入时用 OpenSSL 3.5.9 的 `openssl dgst -shake256 -xoflen 512 -binary`
对相同的 200 字节二进制输入交叉核对了全部输出。样本来自 NIST，测试只读
[冻结文件](SHA256SUMS)，不从本库计算或更新参考值。

## Chapter 004　Keccak-f[1600] 逐轮状态

[`keccak-f1600.txt`](keccak-f1600.txt) 对应 [K01–K03](../../specs/004-keccak-f1600.md)。
来自 [XKCP 的 KeccakF-1600-IntermediateValues.txt](https://github.com/XKCP/XKCP/blob/4017707cade3c1fd42f3c6fa984609db87606700/tests/TestVectors/KeccakF-1600-IntermediateValues.txt)，
原始文件 SHA-256 为 `db0947545a5d91c20b2105aac75fac430deafe0ccaecb660af60044244df30d4`。
按原顺序提取以下字段，使用小写十六进制、单个 ASCII 空格和 LF。

- 第一行 `rc` 后是 24 个轮常量，每个占 16 个十六进制字符。第二行 `rho` 后是
  25 个十进制旋转量，位置为 `x + 5*y`。
- 每组从 `Input of permutation` 取独立的 `input`，到 `State after permutation`
  取 `output`。这两个字段各保留原来的 200 字节顺序，去掉字节间空格。
- 中间的 24 行各从两位十进制轮号 `00` 到 `23` 开始，随后是该轮 `After iota`
  的五行共 25 个数值，每个字保留 16 个十六进制字符。按小端序展开最后一轮
  可还原同组的 `output`。第二组的 `input` 与第一组的 `output` 一致。

共 54 行，内容摘要见 [SHA256SUMS](SHA256SUMS)。另用第三章的 SHAKE256 文件
前五对状态独立核对五次完整置换。只使用公开参考数据，不从待测函数生成任何期望值。

## Chapter 005　SHA-3 与 SHAKE 的字节向量

[`sha3-shake.txt`](sha3-shake.txt) 对应 [S01–S04](../../specs/005-sha3-shake.md)。
共 61 行，46 行来自 NIST CAVP，15 行由 OpenSSL 3.5.9 补充。
两份原始 ZIP 的链接和 SHA-256 见[规范](../../specs/005-sha3-shake.md#独立样本来源)，
转换后的摘要见 [SHA256SUMS](SHA256SUMS)。每行按 `实例 来源 消息 输出` 排列，
列间用一个 ASCII 空格，行末为 LF。消息和输出保留字节顺序，转为小写十六进制。
空消息写成 `-`，省去响应文件中 `Len = 0` 的占位符 `00`。

前 58 行按下表排列。每个实例先取九个消息长度，单位为字节，依次为
`0, 1, R−2, R−1, R, R+1, 2R−1, 2R, 2R+1`。响应文件的 `Len` 等于字节数的八倍。

| 文件名前缀 | R | 固定输出字节数 | 附加的 VariableOut 用例，按 COUNT 选取 |
| --- | ---: | ---: | --- |
| SHA3_224 | 144 | 28 | 无 |
| SHA3_256 | 136 | 32 | 无 |
| SHA3_384 | 104 | 48 | 无 |
| SHA3_512 | 72 | 64 | 无 |
| SHAKE128 | 168 | 16 | 0、1125，输出 16、140 字节 |
| SHAKE256 | 136 | 32 | 0、1245，输出 2、250 字节 |

- `short` 取同名前缀的 `ShortMsg.rsp`，SHA-3 取到 R，SHAKE 取到 2R。
  `long` 取 `LongMsg.rsp` 的第一条，长度为 2R+1。消息取 `Msg`，
  SHA-3 的结果取 `MD`，SHAKE 的结果取 `Output`。
- `prefix` 补齐四种 SHA-3 缺少的 R+1、2R−1、2R 三种长度。
  输入取该实例第一条长消息的相应字节前缀，单独用 OpenSSL 计算每条消息的摘要。
- 每个 SHAKE 实例的九行后面紧接两行 `var<COUNT>`，取自 `VariableOut.rsp`。
  保留完整的 `Msg` 与 `Output`，输出字节数为 `Outputlen / 8`。
- 最后三行 `abc` 以无换行的 ASCII `abc` 为输入，依次用 OpenSSL 计算 SHA3-256、
  SHAKE128 和 SHAKE256 的 32、337 和 273 字节输出。两条 SHAKE 输出都覆盖
  2R+1 字节，短输出按需取前缀。比较两个 256 实例时各用前 32 字节。

导入时还逐条用相同版本的 OpenSSL 复核了全部 46 行 NIST 输出。
操作命令为 `openssl dgst -sha3-256 -binary` 或 `openssl dgst -shake256 -xoflen 273 -binary`，
按实例和输出字节数替换选项，标准输入为解码后的原始消息。
日常验证只读取冻结文件，无需 OpenSSL。

## Chapter 007　两种 NTT 的直接求值

[`ntt.txt`](ntt.txt) 的八组非敏感合成样本用于核对[第七章 N02](../../specs/007-ntt.md) 的全部 256 个位置。
样本由项目按标准的数学定义推算，未采用 NIST 官方测试向量。
输入和输出均取 `[0, q)` 内的规范余数，无 Montgomery 缩放。

- [FIPS 203 §4.3，式 (4.12)–(4.13)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
  给出 128 个二次模多项式。第 k 对先写常数项，再写一次项。
  [附录 A 的勘误建议](https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx)
  说明表中下标 0 的值用于对齐下标。这里直接计算求值点，不读取蝶形常量表。
- [FIPS 204 §7.5，式 (7.1)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
  给出 256 个值。按[第 2.5、7.5 节的勘误建议](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)，
  用 1753 的相应幂作求值点，每个点只代入一次多项式。

两份标准均为 2024 年 8 月版。每行依次写 q、标签、256 个输入、256 个输出，共
514 列，整数为十进制，列间一个 ASCII 空格，行末 LF。先写 q = 3329，再写
q = 8380417。每组按 `one`、`x`、`x2`、`dense` 排列。前三个输入分别是
1、X、X² 的升幂系数，第四个的第 i 项为 `1 + (257i² + 65537i + 79) mod (q − 1)`。

以下伪代码中 `rev_b(k)` 将 k 按固定 b 位反转，保留前导零参与反转。
步长 s 为 2 时先取偶次幂，再取奇次幂，为 1 时取全部系数。循环含两端点。

```text
(q, root, b, s) ∈ {(3329, 17, 7, 2), (8380417, 1753, 8, 1)}
for k = 0 .. (256 / s) − 1
    t = root^(2 · rev_b(k) + 1) mod q
    for h = 0 .. s − 1
        v = 0
        for i = 256 − s + h down to h step s
            v = (v · t + a[i]) mod q
        output[s · k + h] = v
```

例如 X² 在 3329 下以 `17 0 3312 0` 开头，X 在 8380417 下以
`1753 8378664` 开头。一次性 Rust 程序用 `u64` 逐次乘模求幂和求值，
每步至多 `(q − 1)² + (q − 1)`，不调用待测库。使用 rustc 1.100.1，
未优化与 `-O` 构建逐字节一致。程序源文件的 SHA-256 为
`91900238e1cd5ea7d05af7b983d35c600c4c6a0d9d4538d3af79bf2c8352a6e1`。
冻结文件摘要见 [SHA256SUMS](SHA256SUMS)。日常测试只读该文件。

## Chapter 009　从公开种子展开矩阵元素

[`public-matrix.txt`](public-matrix.txt) 的五行结果由独立程序计算，用于
[第九章 A01、A03 和 A05](../../specs/009-public-matrix.md)。
NIST 仅提供了公开输入，未提供这里的矩阵参考值。取
[ACVP-Server 固定提交的 ML-DSA-sigVer-FIPS204 输入](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/prompt.json)
中 `tgId = 3`、`tcId = 44` 的 ML-DSA-65 公钥，解码 `pk` 的前 64 个十六进制字符
得到 32 字节公开种子 ρ。原始 JSON 的 SHA-256 为
`c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb`。
ML-KEM 两行复用同一串字节作为合成输入，按 ML-KEM-1024 的 4 × 4 矩阵选择坐标。

每行用单个 ASCII 空格分隔 262 列，以 LF 结尾。前六列依次为
`q 行 列 ρ SHAKE128的前168字节 已消耗的三字节组数`，后面是 256 个变换域值。
ρ 和 SHAKE128 前缀用小写十六进制，其余列用十进制。行列下标从 0 开始。
输出直接按接收顺序写入，无额外 NTT 或 Montgomery 缩放。

复核时把 `ρ || 列 || 行` 的 34 个原始字节送给 OpenSSL 3.5.9。
例如坐标 (2, 3) 对应的后两字节为 `03 02`。
对 ML-KEM 和 ML-DSA 分别用 `openssl dgst -shake128 -xoflen 840 -binary` 和
`openssl dgst -shake128 -xoflen 894 -binary` 取得足够的字节，按流顺序
每次读三个字节 a、b、c，令 `w = a + 256b + 65536c`。

- [FIPS 203 算法 7、13 及附录 B](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
  规定每组依次取 `w mod 4096` 和 `⌊w / 4096⌋`，分别与 3329 比较。
- [FIPS 204 算法 14、30、32 及附录 C](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
  规定每组取 `w mod 8388608`，与 8380417 比较。

仅接收严格小于 q 的值，满 256 项即停。丢弃候选值不会回退字节流，最后一组
只取了第一个候选也计为一组。已核对 2024 年 8 月版两份标准及
[FIPS 203](https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx)
和 [FIPS 204](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)
的勘误建议，相关的展开顺序和候选值规则不变。

下表的组号与输出项号都从 1 开始。一个 SHAKE128 输出块容纳 56 组三字节，
接收的项数取决于每组产生的候选数和丢弃情况。

| q | (行, 列) | 组数 | 第 1 项 | 第 56 项 | 第 57 项 | 第 256 项 |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 3329 | (2, 3) | 156 | 953 | 1375 | 2601 | 1955 |
| 3329 | (3, 2) | 170 | 2487 | 1861 | 997 | 250 |
| 8380417 | (2, 3) | 256 | 3907089 | 5062741 | 7912880 | 6117861 |
| 8380417 | (3, 2) | 257 | 3516855 | 3202842 | 5120915 | 4898845 |
| 8380417 | (1, 1) | 258 | 8046751 | 425007 | 5054133 | 6459435 |

例如 (2, 3) 的首组为 `11 9e 3b`。ML-KEM 丢弃 3601，再接收 953。
ML-DSA 接收 3907089，该单元无丢弃，第 56、57 项分别来自前两个输出块的
末尾和开头。换成 (3, 2)，ML-DSA 第 164 组 `15 e1 7f` 得到 8380693，
丢弃后第 165 组 `0d 43 65` 才写入第 164 项 6636301。
在 (1, 1)，第 32、33 组 `4f f2 7f`、`be e8 7f` 得到 8385103 和 8382654，
两者都被丢弃，第 34 组 `90 8c 2c` 写入第 32 项 2919568。

一次性程序使用 rustc 1.100.1 和独立 OpenSSL 进程，未调用本库。未优化与
`-O` 构建的输出逐字节相同。程序源文件 SHA-256 为
`117aa48a17ab110baffd79653a9804292195c2b211ef65e4b8d0ddc8cab13560`。
向量文件的摘要见 [SHA256SUMS](SHA256SUMS)，日常验证不依赖 OpenSSL 或网络。

## Chapter 010　ML-DSA 的公开字节格式

[`mldsa-format.txt`](mldsa-format.txt) 用于[第十章 D01–D05](../../specs/010-mldsa-format.md)。
输入提取自第九章同一提交的
[prompt.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/prompt.json)
和 [expectedResults.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204/expectedResults.json)。
两者的 SHA-256 分别为
`c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb` 和
`09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013`。
按 `tgId`、`tcId` 配对，仅取 `signatureInterface = external`、`preHash = pure`
且原样本标记为 `testPassed = true` 的三条。该标记只用于选样，格式测试不作验签结论。

| 参数 | tgId | tcId | 上下文字节 | 公钥字节 | 签名字节 | 签名前缀字节 | z 的多项式个数 | 每项位宽 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 44 | 1 | 3 | 255 | 1312 | 2420 | 32 | 4 | 18 |
| 65 | 3 | 44 | 5 | 1952 | 3309 | 48 | 5 | 20 |
| 87 | 5 | 63 | 116 | 2592 | 4627 | 64 | 7 | 20 |

一行一个样本，按表中顺序，列间一个 ASCII 空格，行末 LF。12 列依次为
`参数 tgId tcId context pk signature z0 z1 max_abs_z first_max_index t1_first message`。
字节串转小写十六进制，整数为十进制。上下文为空时用 `-`。
仅 tcId 44 提取原消息（565 字节），其他两行末尾的 `-` 表示忽略原消息。

第 7–11 列由一次性 Rust 程序按 [FIPS 204 表 1–2、算法 18、19、23、27](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
独立逐位计算。每个字节从低位读到高位。连续 w 位按 `u = Σ bit[j] · 2^j`
还原无符号值，j 从 0 到 w−1。

- 跳过表中的签名前缀，每个多项式读 256 项，每项按表中位宽 w 取
  `z = 2^(w−1) − u`。记录最前两项、全体项的最大绝对值，以及首次取得该值的
  扁平下标 `256 · 多项式下标 + 系数下标`，两个下标都从 0 开始。
- 跳过公钥开头的 32 字节 ρ，读下一个 10 位无符号值，得到 t₁ 的第一项。

例如 tcId 44 的 z 区开头是 `d5 74 16 b5 2b`。按 20 位拆出 423125、179025，
用 524288 分别减去它们得到 101163、345263。五个多项式的最大绝对值按序为
520660、522909、514514、521946、519878。首个最大值在下标 319，对应
`z[1][63] = 522909`。程序使用 rustc 1.100.1，未优化与 `-O` 构建输出逐字节相同。
程序源文件 SHA-256 为 `428ca7c9cabb2b00d298a4dae48002a27c21e17eeac1d451556dd2b8cd6673de`。
冻结文件摘要见 [SHA256SUMS](SHA256SUMS)。

### 公开消息的 tr 与 μ

按 FIPS 204 算法 3、8 和[第 6.3 节勘误建议](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)，
令 `H` 是 OpenSSL 3.5.9 的 `openssl dgst -shake256 -xoflen 64 -binary`，
独立计算 `tr = H(pk)` 和 `μ = H(tr || 00 || len(ctx) || ctx || message)`。
其中 `00` 和上下文字节数各占一个字节。以下为测试中固定的独立参考值，
每项长 64 字节，按所列顺序直接拼接原始字节后计算 SHA-256。

- tcId 44 取 tr，再取七个 μ。输入依次为原样、上下文末字节从 `f7` 改为 `f6`、
  消息首字节从 `14` 改为 `15`、空上下文、255 个零字节的上下文、空消息、
  上下文与消息都为空。每次从原样本独立改变指定字段。拼接摘要为
  `d231c2d0dbaa0329636af347be4dd3d0a42ce0d2f1a6ee817937f58aacd382ba`。
- 依次取 tcId 3、63 的 tr 和空上下文、空消息的 μ，每个公钥各两项。
  拼接摘要为 `6a98e97744a5a482c119221b338152b682340231cf855554f679a3cf42dda292`。

## Chapter 017　纯 ML-DSA 公开验签

[`mldsa-verify.txt`](mldsa-verify.txt) 采用 [FIPS 204 算法 3、8](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf)
的整字节消息，覆盖第十五章用 OpenSSL 复核的 45 例。输入和 NIST 判定来自
[ACVP-Server 固定提交](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-DSA-sigVer-FIPS204)
的 `prompt.json` 和 `expectedResults.json`，原始文件摘要见本页第十章。
两份文件均为 `vsId = 42`、`ML-DSA / sigVer / FIPS204`。
仅取 `signatureInterface = external` 且 `preHash = pure` 的全部组。
按 `(tgId, tcId)` 一一配对，遇到重复、遗漏或未知编号停止导入。

| 参数 | tgId | tcId 范围 | NIST 和 OpenSSL 均接受的 tcId | 均拒绝的条数 |
| --- | ---: | --- | --- | ---: |
| 44 | 1 | 1–15 | 1、3、7 | 12 |
| 65 | 3 | 31–45 | 32、43、44 | 12 |
| 87 | 5 | 61–75 | 63、65、73 | 12 |

按表中组别和样本号升序排列，每行以单个 ASCII 空格分隔九列，以 LF 结尾。
字段为 `参数 tgId tcId testPassed openssl context pk signature message`。
第四列保留 NIST 布尔值，第五列记录 OpenSSL 实测值，均写成 `true` 或 `false`。
后四列按原始字节顺序编码成小写十六进制，空上下文写成 `-`。消息长度为
1 至 8192 字节，上下文长度为 0 至 255 字节。文件保存裸公钥和原始消息。

导入时用 jq 1.6 选出上述记录。独立 Rust 程序按 [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)
将公钥包成 DER SubjectPublicKeyInfo，算法标识符依次为 `2.16.840.1.101.3.4.3.17`、
`2.16.840.1.101.3.4.3.18` 和 `2.16.840.1.101.3.4.3.19`，算法参数缺省。
用 [OpenSSL 3.5.9 pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) 逐例核对。
下面命令中的三个文件分别是包装后的公钥、原始消息和裸签名，空上下文省略最后一行选项。

```sh
openssl pkeyutl -verify -pubin -inkey batch.der -keyform DER \
  -rawin -in batch.msg -sigfile batch.sig \
  -pkeyopt "hexcontext-string:$ctx"
```

退出码 0、标准输出为 `Signature Verified Successfully` 且标准错误为空时记为接受。
退出码 1、标准输出为 `Signature Verification Failure`，且标准错误为空或只含
ML-DSA 提供程序的 `EVP_DigestVerify` 签名失败诊断时记为拒绝。
工具执行错误或未知诊断会停止导入。该版 OpenSSL 与 NIST 的判定逐条一致。

独立导入程序源文件的 SHA-256 为
`d0adb15fa5c2fa3d53b7f648caa58e559dba956eeea1f5815d20831eb012c177`。
rustc 1.100.1 未优化和 `-O` 构建产生相同文件，摘要见 [SHA256SUMS](SHA256SUMS)。
库内测试离线逐条比对两个判定，任何执行错误均使测试失败。测试不调用 OpenSSL 或 jq。

### Chapter 017 的合成交易（V05）

`mldsa-transfer.txt` 按行存放 1952 字节裸公钥、114 字节合成交易和 3309 字节
裸签名。每行均为小写十六进制，末尾带 LF。交易取自 `cargo xtask transfer emit`，
按[交易格式](../../specs/039-transaction.md)独立核对所有字段。签名由外部 OpenSSL
3.5.9 使用一次性 ML-DSA-65 测试密钥、纯模式及九字节 ASCII 上下文
`QGX/TX/v1` 产生，输入为原始交易。临时私钥已移除。签名带随机性，仅冻结公开结果。

公钥从 DER SubjectPublicKeyInfo 核对并去除 22 字节前缀
`308207b2300b0609608648016503040312038207a100`，逐行还原为二进制后可加回该前缀。
原始公钥、消息、签名各自的 SHA-256 依次为

```text
1d57561ae064bdecd167618257d111c76a622c091b3d59cedf1437a4c65d2c3e
1969e71c7a79842b396d6db3eec41ef44c9c50ef9307d70c3403f587f6a1da68
40f9bd789c63de76aec35777831d9cf99213cbe49fadd3706d0e335c0bb0ddbb
```

```sh
openssl pkeyutl -verify -rawin -pubin -inkey pub.der -keyform DER \
  -pkeyopt context-string:QGX/TX/v1 -in tx.bin -sigfile tx.sig
```

原文通过。测试仅将此公钥用于核对签名，没有将合成账户标识绑定到可信身份。

### 第 44 号样本的独立行计算（V03）

`chapter_tc44_first_row` 复用第十章的 `mldsa-format.txt` 中的公开原始字节。
第 0 行的前 12 个系数和两组编码来自独立 Rust 程序，其源文件 SHA-256 为
`1ef537791d8a0c7427767b784d17eefff8e63bae310b7516d585870e5f0e1e6d`。
调试和优化构建输出相同。以下计算只用于核对公开样本，不调用被测库。

1. 按位读出 t₁ 和 z，使用 OpenSSL 3.5.9 SHAKE256 从 c̃ 派生挑战，
   使用 SHAKE128 从 `ρ || j || i` 按 FIPS 204 算法 30 取得每项公开矩阵值。
2. 对每个矩阵元素，用 `x_s = 1753^(2·BitRev8(s)+1) mod q`。第 t 个系数
   等于全部 256 项 `Ahat[s] · x_s^(-t)` 之和乘以 256 的模逆元，再对 q 取模。
   在系数域作普通卷积，次数超过 255 的项按 `X^256 = −1` 折回。
3. 按算法 36、40 得到高位。第 0 行前 12 项中位置 5 和 11 有提示，
   13 增至 14，10 减至 9。每字节先放低四位，前六字节从
   `72 74 d4 c4 c2 a7` 变成 `72 74 e4 c4 c2 97`。
   将全部六行修正后的 768 字节接在 μ 之后，用 OpenSSL SHAKE256
   取 48 字节，结果等于 NIST 原始签名的 c̃。

## Chapter 018　纯 SLH-DSA 公开验签

[`slh-verify.txt`](slh-verify.txt) 用于[第十八章 S18.5](../../specs/018-slh-verify.md)。
原始公开数据来自 NIST ACVP-Server 提交 `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
的 [SLH-DSA-sigVer-FIPS205](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205)。
下表列出两份原始文件和导入结果的 SHA-256。

| 文件 | SHA-256 |
| --- | --- |
| `prompt.json` | `42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad` |
| `expectedResults.json` | `f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe` |
| `slh-verify.txt` | `ede1bf67b091d3fcd2486c4a6e16d095aa48624e2e4d1e9281f5909c2dd3c256` |

先核对两份 JSON 的 `vsId=53`、`algorithm=SLH-DSA`、`mode=sigVer` 和
`revision=FIPS205`，再按 `(tgId, tcId)` 对齐输入与 `testPassed`。全部 504 个样本中，
`signatureInterface=external` 且 `preHash=pure` 的有 12 组，每组 14 个。
要求公钥和签名长度都符合 [FIPS 205 表 2](https://doi.org/10.6028/NIST.FIPS.205)，
在满足这一条件的样本中，分别取 `testPassed=true` 和 `false` 时编号最小的样本。
这样每组的拒绝样本都能通过长度检查，实际走到根值比较。

| 参数集 | tgId | 接受的 tcId | 拒绝的 tcId |
| --- | ---: | ---: | ---: |
| SLH-DSA-SHA2-128f | 1 | 1 | 2 |
| SLH-DSA-SHA2-192f | 3 | 33 | 29 |
| SLH-DSA-SHA2-256f | 5 | 64 | 57 |
| SLH-DSA-SHAKE-128f | 7 | 88 | 85 |
| SLH-DSA-SHAKE-192f | 9 | 120 | 114 |
| SLH-DSA-SHAKE-256f | 11 | 146 | 142 |
| SLH-DSA-SHA2-128s | 19 | 258 | 254 |
| SLH-DSA-SHA2-192s | 21 | 282 | 283 |
| SLH-DSA-SHA2-256s | 23 | 309 | 310 |
| SLH-DSA-SHAKE-128s | 25 | 337 | 338 |
| SLH-DSA-SHAKE-192s | 27 | 368 | 365 |
| SLH-DSA-SHAKE-256s | 29 | 398 | 394 |

按上表组序，每组先写接受样本，再写拒绝样本。每行九列以单个 ASCII 空格分隔，
以 LF 结尾。字段依次为 `parameterSet tgId tcId testPassed openssl context pk signature message`。
第四、五列分别为 NIST 判定和 OpenSSL 实测值，写作 `true` 或 `false`。
后四列为小写十六进制，空上下文用 `-` 表示。这 24 例的消息长度为 1 至 8192 字节，
上下文长度为 0 至 255 字节。

复核时，将裸公钥编码为 DER SubjectPublicKeyInfo，算法参数缺省，BIT STRING
未用位数为零，内容直接放裸公钥。算法标识符以 `2.16.840.1.101.3.4.3` 开头，
按 `128s, 128f, 192s, 192f, 256s, 256f` 的顺序，SHA2 分别追加 20 至 25，SHAKE
分别追加 26 至 31。将原始消息、裸签名还原为二进制。用
[OpenSSL 3.5.9 pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
按 [SLH-DSA 纯模式](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/)
验签。`ctx` 为第六列的十六进制字符串，空上下文省略最后一行选项。消息文件里仅放
原始消息，OpenSSL 自行拼接模式字节、上下文长度和上下文。

```sh
openssl pkeyutl -verify -pubin -inkey pk.der -keyform DER \
  -rawin -in msg.bin -sigfile sig.bin \
  -pkeyopt "hexcontext-string:$ctx"
```

退出码 0、标准输出为 `Signature Verified Successfully` 且标准错误为空时记为接受。
退出码 1、标准输出为 `Signature Verification Failure`，且标准错误为空或只含对应参数集的
`EVP_DigestVerify:provider signature failure:` 和 `digest_verify` 诊断时记为拒绝。
其他情况停止导入。OpenSSL 与 NIST 逐条一致，12 例接受、12 例拒绝。

导入时用 jq 1.6 提取公开数据，用独立 Rust 程序选样、封装公钥、调用 OpenSSL 并写入结果。
输入筛选脚本的 SHA-256 为 `98c332f114bcce4fe60b171b81e96238f2b9c126f2f4cf38d45ebba61d6e3951`，
Rust 程序源码的 SHA-256 为 `3db9033d2974cd3a68d03656b4e564bc12b546095bf894274fedf101f82aaef6`。
rustc 1.100.1 未优化和 `-O` 构建取得相同文件。[库内测试](../internal/slh_acvp.rs)
仅离线读取冻结文件，逐例核对两列判定，运行错误一律使测试失败。

### SHA-2 分块与填充（S18.2）

`sha2.txt` 由独立程序调用 OpenSSL 3.5.9 的 `dgst -sha256 -binary` 和
`dgst -sha512 -binary` 两次计算每条消息。每行三列，分别为十进制字节数、
小写十六进制 SHA-256 和 SHA-512 摘要。列间一个 ASCII 空格，行末 LF。
长度依次为 0、1、3、55、56、63、64、65、111、112、127、128、129、255、256。
3 字节消息为 ASCII 的 `abc`，其余从 `00 01 02 ... fe ff` 取对应前缀。
独立生成程序源文件的 SHA-256 为
`e2bc94635eb8d40d4ef331ef6c56c8d75c728046a4bb0aeeea4c647cd0f65293`。
冻结文件摘要见 [SHA256SUMS](SHA256SUMS)。测试把每条消息拆成前缀、空片段、
后缀并遍历切分位置。标准与长度界限见[第十八章](../../specs/018-slh-verify.md)。

### 第 337 号样本的中间值（S18.3–S18.5）

取上表 SLH-DSA-SHAKE-128s 的第 25 组、第 337 号样本。独立 Rust 程序按
[FIPS 205 算法 4、17、20、24](https://doi.org/10.6028/NIST.FIPS.205)
拼接输入和大端地址，每次使用外部 OpenSSL 3.5.9
`dgst -shake256 -xoflen N -binary`。原始 SHA-256 记录如下。

- 独立程序 `aa531d18274b2ac224e5dd10d14db1fba7d393f4339b1a9995969e56b622dcb8`。
- 逐层检查记录 `5d15d9e73ba1e348ab17a0cd51da39c2b694d626451a51db81425611fc940f65`。

Hmsg 输入为 R、裸公钥、`00 8d`、141 字节上下文和 6408 字节消息，共 6599 字节。
取 30 字节，先按 21、7、2 字节拆开。第一棵树使用第 2515 片叶，输入为种子、
类型 3 的地址及签名偏移 16 至 32 之前的字段。之后每次取 16 字节兄弟节点，
按当前下标奇偶确定左右顺序，用父节点地址计算 16 字节输出。重复 12 层。
对全部 14 个根使用类型 4 的地址，得到 FORS 公钥。
[对应测试](../internal/slh_verify.rs)核对首叶、首个父节点、第一棵树的根与
FORS 公钥。最终期望根直接取自原始公钥的末 16 字节。

## Chapter 021–025　公开互操作与输入边界

| 文件 | 来源和验收范围 |
| --- | --- |
| [mlkem-exchange.txt](mlkem-exchange.txt) | [三组 OpenSSL 公开输入](mlkem-exchange.md)，核对封装公钥摘要、转置矩阵元素和密文重编码 |
| [transfer-signatures.txt](transfer-signatures.txt) | [同一笔交易的 30 份公开签名](transfer-signatures.md)，核对两种签名模式、15 个参数集和消息绑定 |
| [sha3-256-interop.txt](sha3-256-interop.txt) | [241 组逐字节答案](../../specs/025-sha3-256-candidate.md)，含 NIST 原件摘要、转换规则、补充分块边界与三种外部工具的复核 |

上表的来源说明逐项列出 SHA-256。冻结后由 [SHA256SUMS](SHA256SUMS)
与独立文件清单共同检查。核心测试不调用外部工具或接触生成时的秘密。

## Chapter 046–051　公开封装公钥

- [三组 OpenSSL 原始记录](mlkem-exchange.md)中的 DER 前缀和 H(ek) 用于
  [公钥导入导出](../../specs/047-mlkem-spki.md)和[外部复核](../../specs/050-kem-interop.md)。
- [mlkem-check.txt](mlkem-check.txt) 收录 NIST 三个 encapsulationKeyCheck 组的
  30 条公开输入和判定。[来源与摘要](mlkem-check.md)独立于被测编码器。
  [收件人核对](../../specs/051-mlkem-recipient.md)另外使用 OpenSSL 计算的三份登记摘要。

## Chapter 055–057　离线登记与签名管理指令

- [mlkem-updates.txt](mlkem-updates.txt) 包含一把公开的 ML-DSA-65 验签公钥和三份
  已签名的管理指令，覆盖换钥、撤销和同版本冲突。[来源、摘要与复核方式](mlkem-updates.md)
  记录独立的外部 OpenSSL 过程。收件人沿用第 049 章的三把公开样本公钥。

## Chapter 059　管理公钥轮换

- [第二把管理公钥和两份签名](mlkem-admin.txt)沿用第 056 章的两份原文与管理用途。
  [独立复核](mlkem-admin.md)分别验证新旧公钥与对应签名，交叉配对必须拒绝。

## Chapter 068　公开矩阵的完整转置

- [mlkem-matrix.txt](mlkem-matrix.txt) 固定三档公开公钥对应的 29 份 SHAKE128 字节流。
  [来源、顺序与复算](mlkem-matrix.md)记录独立的 OpenSSL 命令与两个文件的摘要。

## Chapter 074–076　签名交易流和多笔回执

- [七份合成交易](transfer-history.txt)共用一把 ML-DSA-65 公钥。独立的
  [生成记录、摘要与复核方法](transfer-history.md)涵盖三笔转账和四种业务拒绝。

## Chapter 080　离线文件分块验签

- [五份分离签名](document-signatures.txt)使用纯 ML-DSA 和 SLH-DSA，覆盖空文件和
  1,048,583 字节原文。见[来源、文件构造与两种复核方法](document-signatures.md)。
