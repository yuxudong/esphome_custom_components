# stove_ble —— 烟灶联动灶具 MiBeacon 广播解密组件

被动监听燃气灶的加密 MiBeacon 广播（Service Data `0xFE95`），用 `bindkey`
独立 AES-CCM 解密出左右灶火力/档位，**完全脱离烟机**，不依赖烟机的蓝牙配对状态。

## 缘起

烟机（`viomi.hood.v8`）固件会频繁丢失灶具配对信息，导致 HA 读不到灶具状态、
烟灶联动失效。本组件让 ESP32-C3 直接抓灶具广播并解密，绕开烟机这个不可靠环节。

## 原理

```
帧 24B: 48 50 | PID(2) | counter(1) | cipher(12) | ext(3) | MIC(4)
bindkey = 16B  = NVS ble/event_rule 里 12B 高熵 + ffffffff
nonce   = MAC[::-1](6) + PID(2) + counter(1) + ext(3)
AAD     = 0x11 ; tag = 4 ; AES-CCM
明文 12B: 01 10 09 <9B payload>
          payload[1] = 左灶火力, payload[3] = 右灶火力, payload[4] = 疑似电量/状态
```

火力值：`0x00`=关，`0x1e`=小火，`0x3c`=中火，`0x5a`=大火，`0xff`=爆炒/最大。
档位映射：`0/1/2/3/4`。

AES-128 + AES-CCM 是自包含纯 C 实现，不依赖 mbedTLS 的 sdkconfig 开关；
算法已用 695 帧历史抓包 + RFC3610 标准向量验证通过（MIC 全通过）。

## 用法

把 `components/stove_ble/` 放到 ESPHome 配置目录的 `components/` 下，然后：

```yaml
external_components:
  - source:
      type: git
      url: https://github.com/yuxudong/esphome_custom_components
    components: [stove_ble]

esp32_ble_tracker:

stove_ble:
  id: stove_hub
  mac_address: "7C:C2:94:4C:98:75"
  bindkey: !secret stove_bindkey     # 16 字节 hex，放在 secrets.yaml
  left_fire_raw:
    name: "Stove Left Fire Raw"
  right_fire_raw:
    name: "Stove Right Fire Raw"
  left_level:
    name: "Stove Left Level"
  right_level:
    name: "Stove Right Level"
  aux:
    name: "Stove Aux"
  decrypted_text:
    name: "Stove Decrypted"
```

`secrets.yaml`:

```yaml
stove_bindkey: 0123456789abcdef0123456789abcdef
```

## 输出的实体

| 实体 | 说明 |
|---|---|
| `left_fire_raw` | 左灶火力原始值（0/30/60/90/255） |
| `right_fire_raw` | 右灶火力原始值 |
| `left_level` / `right_level` | 档位 0=关 1=小 2=中 3=大 4=爆炒 |
| `aux` | payload[4]，疑似电量/状态（0/0x1d/0xff） |
| `decrypted_text` | 解密后 12B payload 的 hex（便于 recorder 留历史/调试） |

## 依赖

- `esp32_ble_tracker`（`active: false` 被动扫描即可）
- 仅 ESP32（`#ifdef USE_ESP32`）

合规：仅用于本人所有的设备。
