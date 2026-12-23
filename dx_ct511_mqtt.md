# dx_ct511_mqtt — DX-CT511 4G Cat.1 模块 MQTT 上报组件

适用于 **DX-PJ14-V1.1**（CT511-A 底板 + DX-CT511，不带 GNSS 定位）的 ESPHome 外部组件。
ESP32 只负责采集传感器，通过串口 AT 指令驱动 **4G 模块内置的 MQTT 客户端**联网上报，ESP32 无需 WiFi 或 ESPHome 的 `mqtt:` 组件。

## 硬件与接线

| 项目 | 说明 |
|---|---|
| 模块 | DX-PJ14-V1.1 = CT511-A 底板 + DX-CT511（4G Cat.1，无 GNSS） |
| 串口参数 | `115200 8N1`，模块默认即为此参数 |
| 电平 | **MAIN_UART 为 1.8V TTL**，ESP32 为 3.3V，TX/RX 双向必须加电平转换（TXB0108 / TXS0102），**不可直连** |
| 供电 | 底板 VIN 5~16V，≥10W（发射峰值电流 ≥1.2A@3.8V），与 ESP32 共地 |
| EN | 默认高使能，可悬空；需要硬复位模块时经电平转换接 EN |

```
ESP32 GPIO17  -> 电平转换 -> 底板 RX
ESP32 GPIO16  <- 电平转换 <- 底板 TX
ESP32 GND     <------------> 底板 GND
5~16V 电源     ------------> 底板 VIN
```

## 使用方式

组件已在本仓库 `components/dx_ct511_mqtt/`，可直接用 git 引用：

```yaml
external_components:
  - source:
      type: git
      url: https://github.com/yuxudong/esphome_custom_components
    components: [dx_ct511_mqtt]

uart:
  id: uart_4g
  tx_pin: GPIO17
  rx_pin: GPIO16
  baud_rate: 115200

dx_ct511_mqtt:
  id: cat1
  uart_id: uart_4g
  mqtt_host: "your.mqtt.broker"
  mqtt_port: 1883
  client_id: "esphome-dx-ct511-gateway"
  # username: "your_user"
  # password: "your_pass"
  topic: "esphome/dx-ct511-gateway/state"
```

完整示例见 [`dx_ct511_mqtt_example.yaml`](dx_ct511_mqtt_example.yaml)；带 INA228 库仑计的完整网关配置见 [`dx_ct511_mqtt_ina228_example.yaml`](dx_ct511_mqtt_ina228_example.yaml)（已脱敏，需按实际参数修改）。

> 建议使用 ESP-IDF 框架（`framework: type: esp-idf`）。TCP 监听功能仅 ESP-IDF 下可用。

## 配置项

| 键 | 默认 | 说明 |
|---|---|---|
| `uart_id` | 必填 | 连接 4G 模块的 UART |
| `apn` | `""` | 留空由模块自动识别；专用物联卡按卡商填写 |
| `mqtt_host` / `mqtt_port` | — / 1883 | Broker 地址与端口 |
| `mqtt_version` | 4 | 4 = MQTT 3.1.1，3 = MQTT 3.1 |
| `client_id` | `esphome-name` | MQTT 客户端 ID |
| `username` / `password` | 空 | 可选认证 |
| `keepalive` | 60 | 秒，30~1800 |
| `qos` / `retain` | 0 / false | 发布 QoS 与 retain |
| `publish_mode` | `json` | `json`：所有实体打包一条 JSON；`individual`：每个实体发到 `<topic>/<object_id>` |
| `topic` | `esphome/<name>/state` | 发布主题 |
| `publish_interval` | 60s | 定时全量上报 |
| `publish_on_change` / `change_debounce` | true / 2s | 状态变化即时上报及防抖 |
| `check_interval` | 60s | `AT+MQTTSTATU?` 心跳检查，断线自动重连 |
| `boot_delay` | 3s | 上电等待模块启动 |
| `max_payload` | 4096 | `AT+MPUBEX` 单次最大载荷 |
| `tcp_bridge_port` | 0 | >0 时开启 WiFi TCP ↔ UART 原始通信监听（仅 ESP-IDF） |
| `tcp_bridge_mode` | `spy` | `spy` 只读镜像 TX/RX；`bridge` 双向独占透传，断开后发 `+++` 恢复 AT |

组件自动收集所有非 internal 的 `sensor` / `binary_sensor` / `text_sensor` 状态。MQTT 键名取实体的 `object_id`，建议用 ASCII 名称或显式设置 `id`，避免纯中文名转成相同下划线 ID 而冲突。

lambda 中可调用：

```cpp
id(cat1).is_connected();   // MQTT 会话是否已建立（独立于发布/心跳等临时事务）
id(cat1).get_status();     // 模块状态字符串
id(cat1).publish_now();    // 立即触发一次全量上报
```

## AT 通信流程

组件内部为非阻塞状态机，命令链如下：

```
AT+QICSGP=1,1,"<apn>"  ->  AT+NETOPEN  ->  AT+MCONFIG="<clientid>","<user>","<pass>"
->  AT+MIPSTART="<host>",<port>,4  ->  AT+MCONNECT=1,<keepalive>
->  AT+MPUBEX="<topic>",<qos>,<retain>,<len>  (等 '>' 后发原始 payload)
->  AT+MQTTSTATU?  (心跳)
```

**注意**：该模块所有 `+XXX: <result>` 形式响应在冒号后有空格（如 `+MIPSTART: SUCCESS`），组件已统一忽略响应中的空白字符后再匹配。断线时按 `MDISCONNECT → MIPCLOSE → NETCLOSE` 清理并重连，初始化连续失败 3 次自动 `AT+RESET`。

## 旁听 UART 与 4G 模块之间的原始通信

开启 `tcp_bridge_port: 6638` + `tcp_bridge_mode: spy` 后，组件把所有发往模块的 AT 指令和模块应答原样镜像到 TCP 客户端，**不抢数据、不影响 MQTT 状态机**。

```yaml
dx_ct511_mqtt:
  ...
  tcp_bridge_port: 6638
  tcp_bridge_mode: spy
```

连上 ESP32 的 AP 后：

```bash
nc 192.168.4.1 6638      # Windows: telnet 192.168.4.1 6638
```

即可实时看到 `AT+QICSGP` / `AT+NETOPEN` / `AT+MCONFIG` / `AT+MIPSTART` / `AT+MCONNECT` / `AT+MPUBEX` 及模块应答的原始字节流。

## 电池库仑计（48V 铅酸 / 52V 锂电）

完整配置见 [`dx_ct511_mqtt_ina228_example.yaml`](dx_ct511_mqtt_ina228_example.yaml)。

- **推荐 INA228（I2C）/ INA229（SPI）**：共模 −0.3~+85V，直接高边测 48V 铅酸均充 58.8V / 52V 锂电满充 58.8V，**无需分压**；20-bit ADC，内置 **40-bit 有符号硬件 CHARGE 累加器**与 ENERGY 累加器。
  - `reset_on_boot: false` 必须设置，否则 ESPHome 初始化发 `RST=1` 会清空硬件累加器。
  - `CURRENT` / `CHARGE` 为有符号（支持充电负电流），`POWER` / `ENERGY` 为无符号（只累加绝对值）。
  - CHARGE 在芯片 RAM 中：MCU 重启可保留，芯片掉电清零。
  - 车规料号 `INA228AQDGSRQ1` 完全兼容，ESPHome 中仍写 `model: INA228`。
- **50A / 75mV 分流器**：`R = 0.075V / 50A = 0.0015 Ω`，`max_current: 50 A`，`adc_range: 0`（±163.84mV，对应 ±109.2A，50A 时占量程 45.8%），`CURRENT_LSB ≈ 95.37 µA`，`SHUNT_CAL = 1875`，分流器功耗 3.75W。必须四端（开尔文）接法，取样线接两个小电压耳。
  - 接线 `IN+` 接电池侧、`IN-` 接负载/充电器侧 → 放电为正、充电为负。
- **INA237 无硬件累加寄存器**，需用 `integration` 平台按电流正负拆两路做软件积分（mAh），配合 `preferences` + `restore: true` 掉电恢复。

## 编译验证

在 ESPHome 2026.11.0 / ESP-IDF 5.5.6 下实编通过（ESP32-C3，`4g_mqtt` + INA237 / INA228 配置均为 0 错误 0 警告）；ESP32（Arduino 与 ESP-IDF 双框架）亦编译通过。
