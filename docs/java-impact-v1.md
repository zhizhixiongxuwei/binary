# Java 字节码内部协议

协议 `java-impact-v1` 由 Scanner 调用 java-checker，仅部署在现有内部网络；无新增外部端口。

1. `GET /v1/java-impact/capabilities` 返回引擎版本、目标 Java 范围、运行库模型说明和输入预算。
2. `POST /v1/java-impact/sessions`，JSON 为 `schemaVersion,inputSha256,javaRelease,applicationType,entryPoints,inputs,targets`。`inputs` 每项为 `sha256,logicalPath,size`；第一项是制品，其余是用户显式选择的本地依赖。`targets` 每项为 `occurrenceId,componentPath,ruleId,prefixes`。`componentPath` 与库存路径完全一致，嵌套包用 `!/` 分隔。返回 `sessionId`。
3. `PUT /v1/java-impact/sessions/{id}/inputs/{index}`，原始 `application/octet-stream`，接收端逐字节限制长度并检查 SHA256；拒绝超长、缺失或摘要不符。
4. `POST /v1/java-impact/sessions/{id}/analyze`，返回 `schemaVersion,inputSha256,javaRelease,viewDigest,results,classes,methods,edges,diagnostics`。`results` 按 occurrence ID 索引，每项含 `state,path,diagnostics,complete,engineVersion,inputSha256,viewDigest,ruleId`。HTTP 429 表示共享重任务槽忙，调用者重试；输入不合法为 400，上传不完整/重复分析为 409，会话失效为 404。子进程超限产生明确 `unknown`，不返回“零漏洞”。
5. 无论成功、失败、取消，Scanner 最终调用 `DELETE /v1/java-impact/sessions/{id}`。会话还会在 10 分钟后过期清理，服务关闭时回收子进程。

`asm-cha-v1` 在独立 JVM 中读取指令，不将输入制品加入 JVM classpath，不启动或加载上传的类。子 JVM 上限 512 MiB、180 秒；输入总量 256 MiB，递归 4 层、512 个包、展开 768 MiB、5 万个类、10 万个方法、30 万条已遍历调用边。Spring/WAR 使用公共方法和构造器的保守入口集合；初始化、显式入口、普通调用、多态和可识别 lambda 参与图计算。

Java 8/11/17/21 用于字节码兼容检查和 Multi-Release JAR 有效视图选择。首版运行库只审校了无回调的少量基本操作；其余未解析运行库、依赖、初始化、反射、动态常量/native 等阻止不可达证明。**这些模型不是四套完整 JDK 运行时，也不声称执行环境已被重建。** 缺口出现时，即使未找到目标调用，也返回未知；已有目标路径可作为“模型中可达”的正证据。

Scanner 校验输入、目标、规则及返回结果的对应关系，最终处置还必须通过规则完整性、环境版本、知识摘要、证据有效期、处置 revision 和 run generation 校验。内部结果不直接改变漏洞状态。

## 方法目标和双引擎对照

`java-impact-v2` 继续使用同一组内部会话端点。能力探针返回协议和引擎列表。v2 请求可指定 `asm-cha-v1` 或 `sootup-cha-v3.0.1`，目标可按类前缀或完整 JVM 签名指定。签名由内部格式的声明类、方法名和描述符组成，且与组件归档路径一起匹配。v1 客户端继续提交原有类前缀请求。

两套引擎使用相同的归档视图。归档解析负责校验哈希、选择 Multi-Release 字节码、保留类的来源，并诊断重复类和缺少的依赖。SootUp 3.0.1 在子 JVM 内把该视图读成 Jimple，进行 CHA 调用图遍历。Scanner 校验两次返回的视图摘要一致。两套引擎共用入口定义与有限运行库模型。SootUp 的负结论还会审核字节码中预期的调用边是否遗漏，因此测量时间包含审核开销。

每个子 JVM 的堆上限为 512 MiB，执行限时 180 秒。耗时包括启动、建立视图、分析与证据序列化。峰值内存来自 Linux `/proc` 中采样的 `VmHWM`，字段缺失表示未采集到样本。没有运行库模型、存在反射或调用边缺口时，负结论保持未知。

新增的 Commons FileUpload、Commons Compress 和 POI OOXML 规则匹配已审校的公共库方法。找到调用路径可用于调查，目标覆盖尚不足以支持自动排除。受影响版本由 Trivy 的组件匹配产生，规则包记录公告中的适用范围和来源。

## 对照运行的 API 与处置

任务工作台的「双引擎可达性对照」发送 `comparison: true`、扫描运行 ID、库存 ID 和环境版本 ID。对照请求无需处置策略。迁移 19 新增两个用于对照摘要和证据的表。读取结果按运行 ID 分页，常规评估、处置版本、自动忽略和到期重评继续使用原有路径。

离线部署需使用同一发布批次的 App、Scanner 和 Java Checker。迁移 19 随 App 启动应用。默认常规引擎为 ASM，更新 Trivy 数据库可以独立安排。对照始终绑定当次扫描的已有命中。
