/*
 * stove_ble.cpp — 见 stove_ble.h
 * AES-128 + AES-CCM 为自包含纯 C 实现（逐行对应用 Python cryptography
 * 验证过的 aes_ccm_selftest.py：695/695 帧 + RFC3610 标准向量通过）。
 */
#include "stove_ble.h"

#ifdef USE_ESP32

#include "esphome/core/log.h"
#include "esphome/core/hal.h"  // millis()
#include "esphome/core/helpers.h"  // parse_hex（hex 格式化本组件自带，不依赖 ESPHome 版本）

#include <cstdio>
#include <cstring>

namespace esphome {
namespace stove_ble {

static const char *const TAG = "stove_ble";

// AES S-box
static const uint8_t SBOX[256] = {
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16};
static const uint8_t RCON[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

static inline uint8_t xtime_(uint8_t a) {
  return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
}
static inline uint8_t gmul_(uint8_t a, uint8_t b) {
  uint8_t r = 0;
  while (b) { if (b & 1) r ^= a; a = xtime_(a); b >>= 1; }
  return r;
}

// 自带 hex 格式化，输出 "01 10 09 ..." 风格。
// 不用 ESPHome 的 format_hex_pretty：新版已改名 format_hex_pretty_to，
// 签名也变了，自带实现可跨 ESPHome 版本稳定编译。
static std::string hex_pretty_(const uint8_t *data, size_t len) {
  static const char digits[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(len * 3);
  for (size_t i = 0; i < len; i++) {
    if (i != 0) out.push_back(' ');
    out.push_back(digits[data[i] >> 4]);
    out.push_back(digits[data[i] & 0x0F]);
  }
  return out;
}

// ======================= 生命周期 =======================

void StoveBle::setup() {
  if (!this->bindkey_valid_) {
    ESP_LOGE(TAG, "bindkey 未配置或非法，组件无法解密");
    return;
  }
  ESP_LOGCONFIG(TAG, "StoveBle 已初始化：bindkey 已配置(16B, 不打印) MAC=%s",
                this->address_str_.c_str());
}

void StoveBle::loop() {
  // 超过 off_timeout_ms 未收到有效帧 -> 判定灶具关闭，把左右火力/档位清零。
  // 只发布一次（closed_reported_），避免每个 loop 重复刷 0。
  if (!this->bindkey_valid_ || this->off_timeout_ms_ == 0 || this->last_frame_ms_ == 0)
    return;
  if (this->closed_reported_) return;
  if (millis() - this->last_frame_ms_ < this->off_timeout_ms_) return;

  this->closed_reported_ = true;
  if (this->left_fire_raw_ != nullptr) this->left_fire_raw_->publish_state(0);
  if (this->right_fire_raw_ != nullptr) this->right_fire_raw_->publish_state(0);
  if (this->left_level_ != nullptr) this->left_level_->publish_state(0);
  if (this->right_level_ != nullptr) this->right_level_->publish_state(0);
  // aux 是电量/状态，不随关火清零，保留最后一次值。
  if (this->decrypted_text_ != nullptr) this->decrypted_text_->publish_state("OFF (timeout)");
  ESP_LOGI(TAG, "%u ms 未收到广播，判定灶具已关闭", this->off_timeout_ms_);
}

void StoveBle::dump_config() {
  ESP_LOGCONFIG(TAG, "StoveBle (灶具 MiBeacon 解密):");
  ESP_LOGCONFIG(TAG, "  MAC: %s", this->address_str_.c_str());
  ESP_LOGCONFIG(TAG, "  bindkey: %s", this->bindkey_valid_ ? "已配置(16B, 未打印)" : "未配置/非法");
  ESP_LOGCONFIG(TAG, "  关火超时: %u ms%s", this->off_timeout_ms_,
                this->off_timeout_ms_ == 0 ? " (禁用)" : "");
}

void StoveBle::set_address(const std::string &mac) {
  this->address_str_ = mac;
  // 解析 "7C:C2:94:4C:98:75" -> 正序 6B，再反转成小端原样存入 mac_rev_
  uint8_t mac_be[6] = {0};
  char buf[3] = {0};
  size_t n = 0;
  for (size_t i = 0; i + 1 < mac.size() && n < 6; i += 3) {
    buf[0] = mac[i]; buf[1] = mac[i + 1]; buf[2] = 0;
    mac_be[n++] = (uint8_t) strtoul(buf, nullptr, 16);
  }
  for (int i = 0; i < 6; i++) this->mac_rev_[i] = mac_be[5 - i];
}

void StoveBle::set_address(uint64_t mac) {
  // 新版 ESPHome 把 mac_address 校验为整数，例如 0x7CC2944C9875ULL（大端）。
  // 转成与字符串版完全一致的 mac_rev_（小端原样），并回填可读字符串。
  uint8_t mac_be[6];
  for (int i = 0; i < 6; i++)
    mac_be[i] = (uint8_t) ((mac >> (8 * (5 - i))) & 0xFF);
  for (int i = 0; i < 6; i++) this->mac_rev_[i] = mac_be[5 - i];

  char tmp[24];
  snprintf(tmp, sizeof(tmp), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac_be[0], mac_be[1], mac_be[2], mac_be[3], mac_be[4], mac_be[5]);
  this->address_str_ = tmp;
}

void StoveBle::set_bindkey(const std::string &hex) {
  this->bindkey_valid_ = parse_hex(hex, this->bindkey_, sizeof(this->bindkey_));
  if (!this->bindkey_valid_) {
    ESP_LOGE(TAG, "bindkey 必须是 32 位合法 hex（16 字节），实际 %u 位", (unsigned) hex.size());
    memset(this->bindkey_, 0, sizeof(this->bindkey_));
  }
}

// ======================= 纯 C AES-128 =======================

void StoveBle::aes128_encrypt_block_(const uint8_t *key, const uint8_t *in, uint8_t *out) const {
  uint8_t rk[176];
  for (int i = 0; i < 16; i++) rk[i] = key[i];
  for (int i = 4; i < 44; i++) {
    uint8_t t[4] = {rk[4*(i-1)], rk[4*(i-1)+1], rk[4*(i-1)+2], rk[4*(i-1)+3]};
    if (i % 4 == 0) {
      uint8_t tmp = t[0];
      t[0] = SBOX[t[1]]; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[tmp];
      t[0] ^= RCON[i/4 - 1];
    }
    for (int j = 0; j < 4; j++) rk[4*i+j] = rk[4*(i-4)+j] ^ t[j];
  }
  uint8_t s[16];
  for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
  for (int rnd = 1; rnd <= 10; rnd++) {
    for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
    uint8_t t[16];
    for (int r = 0; r < 4; r++)
      for (int c = 0; c < 4; c++)
        t[r + 4*c] = s[r + 4*((c + r) % 4)];
    memcpy(s, t, 16);
    if (rnd != 10) {
      for (int c = 0; c < 4; c++) {
        uint8_t a0=s[4*c], a1=s[4*c+1], a2=s[4*c+2], a3=s[4*c+3];
        s[4*c+0] = (uint8_t)(gmul_(a0,2)^gmul_(a1,3)^gmul_(a2,1)^gmul_(a3,1));
        s[4*c+1] = (uint8_t)(gmul_(a0,1)^gmul_(a1,2)^gmul_(a2,3)^gmul_(a3,1));
        s[4*c+2] = (uint8_t)(gmul_(a0,1)^gmul_(a1,1)^gmul_(a2,2)^gmul_(a3,3));
        s[4*c+3] = (uint8_t)(gmul_(a0,3)^gmul_(a1,1)^gmul_(a2,1)^gmul_(a3,2));
      }
    }
    for (int i = 0; i < 16; i++) s[i] ^= rk[16*rnd+i];
  }
  memcpy(out, s, 16);
}

bool StoveBle::ccm_decrypt_(const uint8_t *key, const uint8_t *nonce,
                            const uint8_t *cipher, int cipher_len, const uint8_t *mic,
                            uint8_t aad, uint8_t *pt) const {
  const int L = 3, M = 4;  // nonce=12B -> L=3; tag=4B
  uint8_t a[16], s[16];
  // CTR 先解明文
  memset(a, 0, 16); a[0] = (uint8_t)(L - 1); memcpy(a + 1, nonce, 12);
  for (int blk = 0; blk * 16 < cipher_len; blk++) {
    uint32_t ctr = blk + 1;
    a[13] = (uint8_t)(ctr >> 16); a[14] = (uint8_t)(ctr >> 8); a[15] = (uint8_t)ctr;
    aes128_encrypt_block_(key, a, s);
    for (int i = 0; i < 16 && blk*16+i < cipher_len; i++)
      pt[blk*16+i] = (uint8_t)(cipher[blk*16+i] ^ s[i]);
  }
  // CBC-MAC 对【明文】计算: X0=E(B0), Abs, 明文块
  uint8_t b0[16]; memset(b0, 0, 16);
  b0[0] = (uint8_t)(0x40 | (((M-2)/2) << 3) | (L-1));  // Adata=1, M=4, L=3 -> 0x4A
  memcpy(b0 + 1, nonce, 12);
  b0[13] = (uint8_t)(cipher_len >> 16);
  b0[14] = (uint8_t)(cipher_len >> 8);
  b0[15] = (uint8_t)cipher_len;
  uint8_t x[16];
  aes128_encrypt_block_(key, b0, x);
  uint8_t ab[16]; memset(ab, 0, 16); ab[0] = 0; ab[1] = 1; ab[2] = aad;
  for (int i = 0; i < 16; i++) ab[i] ^= x[i];
  aes128_encrypt_block_(key, ab, x);
  for (int blk = 0; blk * 16 < cipher_len; blk++) {
    uint8_t pb[16]; memset(pb, 0, 16);
    for (int i = 0; i < 16 && blk*16+i < cipher_len; i++) pb[i] = pt[blk*16+i];
    for (int i = 0; i < 16; i++) pb[i] ^= x[i];
    aes128_encrypt_block_(key, pb, x);
  }
  // S0 验签
  memset(a, 0, 16); a[0] = (uint8_t)(L - 1); memcpy(a + 1, nonce, 12);
  uint8_t s0[16]; aes128_encrypt_block_(key, a, s0);
  for (int i = 0; i < M; i++)
    if ((x[i] ^ s0[i]) != mic[i]) return false;
  return true;
}

bool StoveBle::decrypt_frame_(const uint8_t *frame, size_t len, uint8_t *plain) const {
  if (len != 24) return false;
  if (frame[0] != 0x48 || frame[1] != 0x50) return false;  // fc: 加密 MiBeacon
  uint8_t nonce[12];
  memcpy(nonce, this->mac_rev_, 6);       // MAC 小端原样
  memcpy(nonce + 6, frame + 2, 2);        // PID
  nonce[8] = frame[4];                    // counter
  memcpy(nonce + 9, frame + 17, 3);       // ext counter
  return this->ccm_decrypt_(this->bindkey_, nonce, frame + 5, 12, frame + 20, 0x11, plain);
}

uint8_t StoveBle::fire_level_(uint8_t v) {
  if (v == 0) return 0;
  if (v <= 0x1e) return 1;
  if (v <= 0x3c) return 2;
  if (v <= 0x5a) return 3;
  return 4;
}

// ======================= 广播解析 =======================

bool StoveBle::parse_device(const espbt::ESPBTDevice &device) {
  if (!this->bindkey_valid_) return false;
  for (const auto &svc : device.get_service_datas()) {
    const std::vector<uint8_t> &d = svc.data;
    uint8_t plain[12];
    memset(plain, 0, 12);
    if (!this->decrypt_frame_(d.data(), d.size(), plain)) continue;

    // 收到一帧 MIC 校验通过的广播，说明灶具在线：刷新心跳、撤销"已关火"判定。
    // 放在去重之前，这样即使 payload 与上一帧相同（灶具常发同状态帧）也算在线。
    this->last_frame_ms_ = millis();
    const bool was_closed = this->closed_reported_;
    if (was_closed) this->closed_reported_ = false;

    std::string plain_hex = hex_pretty_(plain, 12);
    // 去重；但从"已关火"恢复时必须重发一次真实火力（此前被 loop() 清零了），
    // 否则 payload 与关火前相同的话，传感器会一直卡在 0。
    if (plain_hex == this->last_plain_hex_ && !was_closed) continue;
    this->last_plain_hex_ = plain_hex;

    uint8_t left = plain[4];   // payload[1]
    uint8_t right = plain[6];  // payload[3]
    uint8_t aux = plain[7];    // payload[4]

    if (this->left_fire_raw_ != nullptr) this->left_fire_raw_->publish_state(left);
    if (this->right_fire_raw_ != nullptr) this->right_fire_raw_->publish_state(right);
    if (this->left_level_ != nullptr) this->left_level_->publish_state(fire_level_(left));
    if (this->right_level_ != nullptr) this->right_level_->publish_state(fire_level_(right));
    if (this->aux_ != nullptr) this->aux_->publish_state(aux);
    if (this->decrypted_text_ != nullptr) this->decrypted_text_->publish_state(plain_hex);

    ESP_LOGI(TAG, "解密成功 plain=%s 左=%u(%u) 右=%u(%u) aux=%u",
             plain_hex.c_str(), left, fire_level_(left), right, fire_level_(right), aux);
  }
  return false;  // 不消费，ble_presence 等其它 listener 仍可处理该设备
}

}  // namespace stove_ble
}  // namespace esphome

#endif  // USE_ESP32
