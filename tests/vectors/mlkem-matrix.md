# 第 068 章　转置矩阵的 29 份 SHAKE128 输出

[mlkem-matrix.txt](mlkem-matrix.txt) 共 48,997 字节，SHA-256 为
`f47dfd8a76175558e2097552c0e3c470d2eb97d527858aba1bd3699789a35c97`。
取自 [021 的三份非敏感公开样本](mlkem-exchange.md)，原始文件 SHA-256 为
`071f57dd79915e4f3afeafe5c61207a6f7e752846884cdaf1414f727ee2ee5e1`。
本文件由外部 OpenSSL 3.5.9 生成，不使用核心库计算期望值。
按 [068](../../specs/068-mlkem-public-inputs.md) 核对公开矩阵，禁止用于判断私钥、封装或解封装的正确性。

## 重现一项

每条原始记录的第二列是完整裸公钥的小写十六进制。取其末尾 64 个字符作为 ρ。
下例复算 ML-KEM-768 的转置矩阵第 1 行第 2 列，行列从 0 开始。
`0102` 解码后仅占两个字节。整个输入只有 34 字节，不带行尾。

```sh
rho=$(awk '$1 == 768 {print substr($2, length($2)-63)}' tests/vectors/mlkem-exchange.txt)
printf '%s0102' "$rho" | xxd -r -p | openssl dgst -shake128 -xoflen 840 -binary | xxd -p | tr -d '\n'
```

文件按 512、768、1024 顺序排列。每一档先从 0 到 k−1 遍历 i，在每个 i 内从 0 到 k−1
遍历 j，分别计算 `SHAKE128(ρ || byte(i) || byte(j), 840 字节)`。四列为档位、i、j、
1680 个小写十六进制字符。前三列十进制且无前导零，单个 ASCII 空格分隔，行尾 LF。
三档各有 4、9、16 行。每档的 (0,1) 与原始样本的第五列一致。

[核心测试](../internal/mlkem_public_inputs.rs)按位读取每一个 12 位值，
舍弃大于等于 3329 的值，按接受次序核对 256 个坐标，同时检查 t̂ 的每个字段。
[宿主工具](../../xtask/src/kem_interop.rs)按坐标复算并比较完整 840 字节，
包括取得 256 项后核心不再读取的后缀。两个检查使用相同的原始样本。
生成工具与复算工具同属 OpenSSL，二者不能计为两份独立实现。
