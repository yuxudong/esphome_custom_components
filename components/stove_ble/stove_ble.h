/*
 * stove_ble.h — 烟灶联动：灶具 MiBeacon 广播解密 ESPHome 组件
 *
 * 被动监听灶具 (7C:C2:94:4C:98:75) 的加密 MiBeacon 广播（Service Data 0xFE95），
 * 用 bindkey 独立 AES-CCM 解密，输出左右灶火力/档位/状态，完全不依赖烟机配对。
 *
 * 协议（已用 695 帧历史抓包 + RFC3610 向量验证）：
 *   帧 24B: 48 50 | PID(2) | counter(1) | cipher(12) | ext(3) | MIC(4)
 *   bindkey = 16B（NVS 12B 高熵 + ffffffff）
 *   nonce   = MAC[::-1](6) + PID(2) + counter(1) + ext(3)
 *   AAD = 0x11, tag = 4, AES-CCM
 *   明文 12B: 01 10 09 <9B payload>，payload[1]=左灶火力，payload[3]=右灶火力
 *
 * 火力值: 0=关, 0x1e=小火, 0x3c=中火, 0x5a=大火, 0xff=爆炒/最大
 * 档位映射: 0/1/2/3/4
 *
 * 关火兜底: 超过 off_timeout 没收到有效广播 -> 左右火力/档位清零。
 */
#pragma once

#ifdef USE_ESP32

#include "esphome/core/component.h"
#include "esphome/components/esp32_ble_tracker/esp32_ble_tracker.h"
#include "esphome/components/sensor/sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"

#include <cstdint>
#include <string>
#include <vector>

namespace esphome {
namespace stove_ble {

namespace espbt = esphome::esp32_ble_tracker;

class StoveBle final : public Component, public espbt::ESPBTDeviceListener {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::DATA; }

  // ---- 配置注入（Python codegen 调用） ----
  void set_address(const std::string &mac);
  void set_address(uint64_t mac);  // 新版 ESPHome 把 mac_address 校验为整数时走这里
  void set_bindkey(const std::string &hex);
  void set_off_timeout(uint32_t ms) { this->off_timeout_ms_ = ms; }  // 超时判定关火，0=禁用
  void set_left_fire_raw(sensor::Sensor *s) { this->left_fire_raw_ = s; }
  void set_right_fire_raw(sensor::Sensor *s) { this->right_fire_raw_ = s; }
  void set_left_level(sensor::Sensor *s) { this->left_level_ = s; }
  void set_right_level(sensor::Sensor *s) { this->right_level_ = s; }
  void set_aux(sensor::Sensor *s) { this->aux_ = s; }
  void set_decrypted_text(text_sensor::TextSensor *t) { this->decrypted_text_ = t; }

  // ESPBTDeviceListener：被动解析广播
  bool parse_device(const espbt::ESPBTDevice &device) override;

 protected:
  // 纯 C AES-128 加密单块（column-major state）
  void aes128_encrypt_block_(const uint8_t *key, const uint8_t *in, uint8_t *out) const;
  // AES-CCM 解密：nonce 12B, M=4, AAD=1B, payload 12B；MIC 通过返回 true
  bool ccm_decrypt_(const uint8_t *key, const uint8_t *nonce, const uint8_t *cipher,
                    int cipher_len, const uint8_t *mic, uint8_t aad, uint8_t *pt) const;
  // 尝试解析一帧 24B 加密帧 -> 12B 明文
  bool decrypt_frame_(const uint8_t *frame, size_t len, uint8_t *plain) const;
  // 火力原始值 -> 档位
  static uint8_t fire_level_(uint8_t v);

  uint8_t bindkey_[16]{0};
  bool bindkey_valid_{false};
  uint8_t mac_rev_[6]{0};  // MAC 小端原样（nonce 用），来自 set_address 反转
  std::string address_str_{};

  uint32_t off_timeout_ms_{15000};  // 超过此时间未收到灶具广播 -> 判定关火
  uint32_t last_frame_ms_{0};       // 最近一次成功解密帧的时间(millis)
  bool closed_reported_{false};     // 是否已经发布过"关火"，避免每 loop 重复发布

  sensor::Sensor *left_fire_raw_{nullptr};
  sensor::Sensor *right_fire_raw_{nullptr};
  sensor::Sensor *left_level_{nullptr};
  sensor::Sensor *right_level_{nullptr};
  sensor::Sensor *aux_{nullptr};
  text_sensor::TextSensor *decrypted_text_{nullptr};

  std::string last_plain_hex_{};  // 去重：同一 payload 只发布一次
};

}  // namespace stove_ble
}  // namespace esphome

#endif  // USE_ESP32
