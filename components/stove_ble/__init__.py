"""ESPHome 组件：烟灶联动 —— 灶具 MiBeacon 广播解密（stove_ble）。

脱离烟机、由 ESP32-C3 被动抓灶具 (7C:C2:94:4C:98:75) 的 MiBeacon 加密广播，
用 bindkey 独立解密出左右灶火力 / 档位 / 状态，不依赖烟机的蓝牙配对状态。

- 继承 ESPBTDeviceListener，只监听广播（不连 GATT），zero 外部依赖。
- AES-128 + AES-CCM 用自包含纯 C 实现（不依赖 mbedTLS 的 sdkconfig 开关）。
  算法已用 695 帧历史抓包 + RFC3610 标准向量验证通过。
- 协议参数：
    bindkey = 16B  = NVS ble/event_rule 里 12B 高熵 + ffffffff
    nonce   = MAC[::-1](6) + PID(2) + counter(1) + ext_counter(3)
    AAD     = 0x11 ; tag = 4 ; payload = 12B
    object  = 0x1001 (火力)，payload[1]=左灶火力, payload[3]=右灶火力
- 关火兜底：超过 off_timeout 没收到有效广播就把左右火力/档位清零（默认15s）。

合规：仅用于本人所有的设备。
"""
import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import sensor, text_sensor, esp32_ble_tracker
from esphome.const import (
    CONF_ID,
    CONF_BINDKEY,
    CONF_MAC_ADDRESS,
    STATE_CLASS_MEASUREMENT,
)
from esphome.core import CORE

CODEOWNERS = ["@Yuxudong"]
DEPENDENCIES = ["esp32_ble_tracker"]
AUTO_LOAD = ["sensor", "text_sensor"]

stove_ble_ns = cg.esphome_ns.namespace("stove_ble")
StoveBle = stove_ble_ns.class_(
    "StoveBle", esp32_ble_tracker.ESPBTDeviceListener, cg.Component
)

CONFIG_SCHEMA = (
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(StoveBle),
            cv.Required(CONF_BINDKEY): cv.bind_key,
            cv.Required(CONF_MAC_ADDRESS): cv.mac_address,
            # 超时判定关火：超过该时间没收到灶具广播就把左右火力清零。
            # 灶具正常约 10s 发一帧，默认 15s（比正常间隔有余量，又不至于误判）。
            cv.Optional("off_timeout", default="15s"): cv.positive_time_period_milliseconds,
            # 左/右灶火力原始值（0 / 1e / 3c / 5a / ff）
            cv.Optional("left_fire_raw"): sensor.sensor_schema(
                accuracy_decimals=0, state_class=STATE_CLASS_MEASUREMENT
            ),
            cv.Optional("right_fire_raw"): sensor.sensor_schema(
                accuracy_decimals=0, state_class=STATE_CLASS_MEASUREMENT
            ),
            # 档位：0=关 1=小火 2=中火 3=大火 4=爆炒
            cv.Optional("left_level"): sensor.sensor_schema(
                accuracy_decimals=0, state_class=STATE_CLASS_MEASUREMENT
            ),
            cv.Optional("right_level"): sensor.sensor_schema(
                accuracy_decimals=0, state_class=STATE_CLASS_MEASUREMENT
            ),
            # payload[4] 疑似电量/状态（0 / 0x1d / 0xff）
            cv.Optional("aux"): sensor.sensor_schema(
                accuracy_decimals=0, state_class=STATE_CLASS_MEASUREMENT
            ),
            # 解密后 12B payload 的 hex 文本（便于 recorder 留历史/调试）
            cv.Optional("decrypted_text"): text_sensor.text_sensor_schema(),
        }
    )
    .extend(esp32_ble_tracker.ESP_BLE_DEVICE_SCHEMA)
    .extend(cv.COMPONENT_SCHEMA)
)


async def to_code(config):
    # writer 只复制出现在 CORE.config 顶层段里的组件源码。本组件的 sensor /
    # text_sensor 是 stove_ble 顶层段的子项，若 YAML 里没有单独的 sensor: 段，
    # 光靠 AUTO_LOAD 只会打开 USE_SENSOR，不会复制 sensor.h/.cpp。这里补空段
    # 让 writer 把源码带进 build/src，用户 YAML 就无需写占位传感器。
    await sensor.to_code(CORE.config.setdefault("sensor", []))
    await text_sensor.to_code(CORE.config.setdefault("text_sensor", []))

    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await esp32_ble_tracker.register_ble_device(var, config)

    cg.add(var.set_address(config[CONF_MAC_ADDRESS].as_hex))
    cg.add(var.set_bindkey(config[CONF_BINDKEY]))
    cg.add(var.set_off_timeout(config["off_timeout"].total_milliseconds))

    for key, setter in (
        ("left_fire_raw", "set_left_fire_raw"),
        ("right_fire_raw", "set_right_fire_raw"),
        ("left_level", "set_left_level"),
        ("right_level", "set_right_level"),
        ("aux", "set_aux"),
    ):
        if key in config:
            sens = await sensor.new_sensor(config[key])
            cg.add(getattr(var, setter)(sens))

    if "decrypted_text" in config:
        ts = await text_sensor.new_text_sensor(config["decrypted_text"])
        cg.add(var.set_decrypted_text(ts))
