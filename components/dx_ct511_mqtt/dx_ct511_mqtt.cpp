#include "dx_ct511_mqtt.h"

#include "esphome/core/application.h"
#include "esphome/core/log.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>

#ifdef USE_ESP_IDF
#include <errno.h>
#include <fcntl.h>
#include <lwip/sockets.h>
#include <unistd.h>
#endif

namespace esphome::dx_ct511_mqtt {

static const char *const TAG = "dx_ct511_mqtt";

namespace {

std::string sanitize_name_(const char *raw) {
  std::string out;
  if (raw == nullptr) {
    return "sensor";
  }
  for (const char *p = raw; *p != '\0'; ++p) {
    const unsigned char c = static_cast<unsigned char>(*p);
    if (std::isalnum(c) || c == '_' || c == '-') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('_');
    }
  }
  return out.empty() ? "sensor" : out;
}

template<typename E>
std::string entity_key_of_(E *entity) {
  if constexpr (HasObjectIdTo<E>::value) {
    char buf[64];
    const size_t n = entity->write_object_id_to(buf, sizeof(buf));
    return std::string(buf, n);
  } else {
    return sanitize_name_(entity->get_name().c_str());
  }
}

// 模块响应的冒号后可能带空格（如 "+MIPSTART: SUCCESS"），
// 匹配 AT 结果时统一去掉空白字符，避免漏判成功/失败。
std::string strip_spaces_(const std::string &s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == ' ' || c == '\t') {
      continue;
    }
    out.push_back(c);
  }
  return out;
}

}  // namespace

void DxCt511MqttComponent::setup() {
  ESP_LOGCONFIG(TAG, "DX-PJ14-V1.1 / DX-CT511 4G MQTT 上报组件 (无 GNSS)");
  ESP_LOGCONFIG(TAG, "  Broker: %s:%u (MQTT %u), ClientID: '%s'", this->host_.c_str(),
                this->port_, this->mqtt_version_, this->client_id_.c_str());
  ESP_LOGCONFIG(TAG, "  Topic: '%s', Mode: %s, Interval: %u ms, QoS: %u",
                this->topic_.c_str(),
                this->publish_mode_ == JSON ? "json" : "individual",
                (unsigned int) this->publish_interval_, this->qos_);

  // 未显式指定 client_id 时使用 ESPHome 节点名，避免空 ID 被 Broker 拒绝
  if (this->client_id_.empty()) {
    this->client_id_ = "esphome_" + sanitize_name_(App.get_name().c_str());
  }

  // AT+MCONFIG="clientid"[,"username","password"]
  this->mconfig_cmd_ = "AT+MCONFIG=\"" + escape_at_(this->client_id_) + "\"";
  if (!this->username_.empty() || !this->password_.empty()) {
    this->mconfig_cmd_ += ",\"" + escape_at_(this->username_) + "\",\"" +
                          escape_at_(this->password_) + "\"";
  }
  // AT+MIPSTART="address",port[,version]  (4 = MQTT 3.1.1)
  this->mipstart_cmd_ = "AT+MIPSTART=\"" + escape_at_(this->host_) + "\"," +
                        std::to_string(this->port_) + "," +
                        std::to_string(this->mqtt_version_);
  // AT+MCONNECT=clean_session,keepalive  (1 = 临时会话)
  this->mconnect_cmd_ =
      "AT+MCONNECT=1," + std::to_string(this->keepalive_);

  // 订阅所有实体状态变化，用于即时上报（带防抖）
  if (this->publish_on_change_) {
#ifdef USE_SENSOR
    for (auto *s : App.get_sensors()) {
      if (s != nullptr && !s->is_internal()) {
        s->add_on_state_callback([this](auto &&) { this->on_state_change_(); });
      }
    }
#endif
#ifdef USE_BINARY_SENSOR
    for (auto *b : App.get_binary_sensors()) {
      if (b != nullptr && !b->is_internal()) {
        b->add_on_state_callback([this](auto &&) { this->on_state_change_(); });
      }
    }
#endif
#ifdef USE_TEXT_SENSOR
    for (auto *t : App.get_text_sensors()) {
      if (t != nullptr && !t->is_internal()) {
        t->add_on_state_callback([this](auto &&) { this->on_state_change_(); });
      }
    }
#endif
  }

  this->setup_tcp_bridge_();

  this->wait_until_ms_ = millis() + this->boot_delay_;
  this->enter_stage_(Stage::BOOT_WAIT);
}

void DxCt511MqttComponent::dump_config() {
  ESP_LOGCONFIG(TAG, "DX-PJ14-V1.1 / DX-CT511 4G MQTT:");
  ESP_LOGCONFIG(TAG, "  APN: '%s'", this->apn_.c_str());
  ESP_LOGCONFIG(TAG, "  Broker: %s:%u", this->host_.c_str(), this->port_);
  ESP_LOGCONFIG(TAG, "  Topic: '%s', Keepalive: %u s", this->topic_.c_str(),
                this->keepalive_);
  if (this->tcp_bridge_port_ != 0) {
    ESP_LOGCONFIG(TAG, "  TCP UART monitor: port %u, mode: %s",
                  this->tcp_bridge_port_,
                  this->tcp_bridge_mode_ == 0 ? "spy" : "bridge");
  }
}

void DxCt511MqttComponent::loop() {
#ifdef USE_ESP_IDF
  if (this->tcp_bridge_port_ != 0) {
    this->loop_tcp_bridge_();
    // 仅 bridge 独占模式才暂停 AT 状态机；spy 模式照常运行
    if (this->tcp_bridge_mode_ == 1 &&
        (this->bridge_client_ >= 0 || this->bridge_exit_pending_)) {
      return;
    }
  }
#endif

  this->read_uart_();

  if (this->stage_ == Stage::BOOT_WAIT) {
    if (millis() >= this->wait_until_ms_) {
      this->start_init_();
    }
    return;
  }

  this->check_txn_timeout_();

  if (this->stage_ == Stage::CONNECTED) {
    this->handle_connected_();
  }
}

void DxCt511MqttComponent::enter_stage_(Stage stage) {
  this->stage_ = stage;
  this->stage_start_ms_ = millis();
}

// ---------------------------------------------------------------------------
// 初始化 / 重连状态机
// ---------------------------------------------------------------------------

void DxCt511MqttComponent::start_init_() {
  this->enter_stage_(Stage::INIT);
  this->init_step_ = 0;
  this->run_init_step_();
}

void DxCt511MqttComponent::run_init_step_() {
  if (this->stage_ != Stage::INIT) {
    return;
  }
  switch (this->init_step_++) {
    case 0:  // 确认模块 AT 串口就绪
      this->status_ = "at";
      this->send_at_("AT", "OK", 3000, [this](bool ok, const std::string &) {
        if (ok)
          this->run_init_step_();
        else
          this->init_failed_("AT 无响应");
      });
      break;
    case 1:  // 关闭回显，简化响应解析
      this->status_ = "ate0";
      this->send_at_("ATE0", "OK", 3000, [this](bool ok, const std::string &) {
        if (ok)
          this->run_init_step_();
        else
          this->init_failed_("ATE0 失败");
      });
      break;
    case 2:  // 配置 APN（留空则自动识别 SIM 卡运营商）
      this->status_ = "apn";
      this->send_at_("AT+QICSGP=1,1,\"" + escape_at_(this->apn_) + "\",\"\",\"\"",
                     "OK", 5000, [this](bool ok, const std::string &) {
                       if (ok)
                         this->run_init_step_();
                       else
                         this->init_failed_("QICSGP 失败");
                     });
      break;
    case 3:  // 开启移动数据网络
      this->status_ = "netopen";
      this->send_at_(
          "AT+NETOPEN", "+NETOPEN:SUCCESS", 30000,
          [this](bool ok, const std::string &resp) {
            // 重连时网络可能仍处于激活状态，模块返回 "+NETOPEN:FAIL Error: 902 已激活"
            if (ok || resp.find("902") != std::string::npos ||
                resp.find("已激活") != std::string::npos) {
              this->run_init_step_();
            } else {
              this->init_failed_("NETOPEN 失败");
            }
          },
          "+NETOPEN:FAIL");
      break;
    case 4:  // 配置 MQTT 客户端 ID / 用户名 / 密码
      this->status_ = "mconfig";
      this->send_at_(this->mconfig_cmd_, "OK", 5000,
                     [this](bool ok, const std::string &) {
                       if (ok)
                         this->run_init_step_();
                       else
                         this->init_failed_("MCONFIG 失败");
                     });
      break;
    case 5:  // 配置 MQTT 服务器地址与端口
      this->status_ = "mipstart";
      this->send_at_(
          this->mipstart_cmd_, "+MIPSTART:SUCCESS", 30000,
          [this](bool ok, const std::string &) {
            if (ok)
              this->run_init_step_();
            else
              this->init_failed_("MIPSTART 失败");
          },
          "+MIPSTART:FAILURE");
      break;
    case 6:  // 连接 MQTT 服务器
      this->status_ = "mconnect";
      this->send_at_(
          this->mconnect_cmd_, "+MCONNECT:SUCCESS", 30000,
          [this](bool ok, const std::string &) {
            if (ok)
              this->run_init_step_();
            else
              this->init_failed_("MCONNECT 失败");
          },
          "+MCONNECT:FAILURE");
      break;
    default:
      this->on_connected_();
      break;
  }
}

void DxCt511MqttComponent::init_failed_(const std::string &reason) {
  this->mqtt_connected_ = false;
  ESP_LOGW(TAG, "初始化失败: %s", reason.c_str());
  this->status_ = "init_error";
  this->init_failures_++;
  if (this->init_failures_ >= 3) {
    this->init_failures_ = 0;
    ESP_LOGW(TAG, "连续 3 次失败，发送 AT+RESET 重启 4G 模块");
    // 模块重启后可能不再回 OK，直接写串口、不建立 AT 事务
    this->write_str("AT+RESET\r\n");
    this->wait_until_ms_ = millis() + 8000;
  } else {
    this->wait_until_ms_ = millis() + 2000;
  }
  this->enter_stage_(Stage::BOOT_WAIT);
}

void DxCt511MqttComponent::on_connected_() {
  this->mqtt_connected_ = true;
  this->enter_stage_(Stage::CONNECTED);
  this->status_ = "connected";
  this->init_failures_ = 0;
  this->publish_failures_ = 0;
  this->last_publish_ms_ = millis();
  this->last_status_ms_ = millis();
  this->change_pending_ = false;
  ESP_LOGI(TAG, "4G MQTT 已连接，开始上报 ESPHome 实体状态");
  this->queue_snapshot_();
  this->start_next_publish_();
}

void DxCt511MqttComponent::begin_reconnect_() {
  this->mqtt_connected_ = false;
  ESP_LOGW(TAG, "MQTT 连接异常，开始重连");
  this->status_ = "reconnecting";
  this->pub_queue_.clear();
  this->enter_stage_(Stage::RECONNECTING);
  this->reconnect_step_ = 0;
  this->run_reconnect_step_();
}

void DxCt511MqttComponent::run_reconnect_step_() {
  if (this->stage_ != Stage::RECONNECTING) {
    return;
  }
  switch (this->reconnect_step_++) {
    case 0:
      this->send_at_("AT+MDISCONNECT", "+MDISCONNECT:SUCCESS", 3000,
                     [this](bool, const std::string &) {
                       this->run_reconnect_step_();
                     },
                     "+MDISCONNECT:FAILURE");
      break;
    case 1:
      this->send_at_("AT+MIPCLOSE", "+MIPCLOSE:SUCCESS", 3000,
                     [this](bool, const std::string &) {
                       this->run_reconnect_step_();
                     },
                     "+MIPCLOSE:FAILURE");
      break;
    case 2:
      this->send_at_("AT+NETCLOSE", "OK", 5000,
                     [this](bool, const std::string &) {
                       this->wait_until_ms_ = millis() + 1000;
                       this->enter_stage_(Stage::BOOT_WAIT);
                     });
      break;
    default:
      this->wait_until_ms_ = millis() + 1000;
      this->enter_stage_(Stage::BOOT_WAIT);
      break;
  }
}

// ---------------------------------------------------------------------------
// AT 事务引擎（非阻塞）
// ---------------------------------------------------------------------------

void DxCt511MqttComponent::send_at_(const std::string &command,
                                    const std::string &success_tok,
                                    uint32_t timeout_ms, AtCallback callback,
                                    const std::string &fail_tok,
                                    bool expect_prompt,
                                    std::function<void()> prompt_callback) {
  if (this->txn_active_) {
    ESP_LOGW(TAG, "上一条 AT 指令尚未完成，忽略: %s", command.c_str());
    return;
  }
  this->txn_ = AtTxn{};
  this->txn_.command = command;
  this->txn_.success_tok = success_tok;
  this->txn_.fail_tok = fail_tok;
  this->txn_.timeout_ms = timeout_ms;
  this->txn_.start_ms = millis();
  this->txn_.expect_prompt = expect_prompt;
  this->txn_.callback = std::move(callback);
  this->txn_.prompt_callback = std::move(prompt_callback);
  this->txn_active_ = true;
  this->rx_line_.clear();

  ESP_LOGV(TAG, ">> %s", command.c_str());
  this->write_str(command.c_str());
  this->write_str("\r\n");
}

void DxCt511MqttComponent::read_uart_() {
  while (this->available()) {
    uint8_t c = 0;
    if (!this->read_byte(&c)) {
      break;
    }
    // spy 模式：把模块发来的每个字节原样镜像给 TCP 监听端
    if (this->tcp_bridge_port_ != 0 && this->tcp_bridge_mode_ == 0) {
      this->mirror_to_tcp_(&c, 1);
    }
    // AT+MPUBEX 返回 '>' 后进入数据输入模式，该提示符可能不带 CRLF
    if (this->txn_active_ && this->txn_.expect_prompt &&
        !this->txn_.prompt_received && c == '>' && this->rx_line_.empty()) {
      this->txn_.prompt_received = true;
      ESP_LOGV(TAG, "<< > (等待 payload)");
      if (this->txn_.prompt_callback) {
        this->txn_.prompt_callback();
      }
      continue;
    }
    if (c == '\r') {
      continue;
    }
    if (c == '\n') {
      if (!this->rx_line_.empty()) {
        this->handle_line_(this->rx_line_);
        this->rx_line_.clear();
      }
      continue;
    }
    if (this->rx_line_.size() < 512) {
      this->rx_line_.push_back(static_cast<char>(c));
    } else {
      this->rx_line_.clear();  // 丢弃异常长行，防止缓冲区溢出
    }
  }
#ifdef USE_ESP_IDF
  // spy 模式：读完 UART 立即把镜像数据推出去
  if (this->tcp_bridge_port_ != 0 && this->tcp_bridge_mode_ == 0) {
    this->flush_tcp_pending_();
  }
#endif
}

void DxCt511MqttComponent::handle_line_(const std::string &line) {
  if (line.empty()) {
    return;
  }
  ESP_LOGV(TAG, "<< %s", line.c_str());
  const std::string compact = strip_spaces_(line);

  if (this->txn_active_) {
    // ATE0 生效之前模块可能回显刚发送的指令
    if (!this->txn_.echo_seen && line == this->txn_.command) {
      this->txn_.echo_seen = true;
      return;
    }
    this->txn_.response += line;
    this->txn_.response += '\n';

    if (!this->txn_.success_tok.empty() &&
        compact.find(strip_spaces_(this->txn_.success_tok)) !=
            std::string::npos) {
      this->finish_txn_(true);
      return;
    }
    if (!this->txn_.fail_tok.empty() &&
        compact.find(strip_spaces_(this->txn_.fail_tok)) !=
            std::string::npos) {
      this->finish_txn_(false);
      return;
    }
    if (compact.find("ERROR") != std::string::npos) {
      this->finish_txn_(false);
      return;
    }
    return;
  }

  // 无活动事务时的 URC（例如 MQTT 被动断开）
  if (this->stage_ == Stage::CONNECTED &&
      compact.find("+MQTTSTATU:0") != std::string::npos) {
    this->begin_reconnect_();
  }
}

void DxCt511MqttComponent::finish_txn_(bool ok) {
  std::string response = std::move(this->txn_.response);
  AtCallback cb = std::move(this->txn_.callback);
  this->txn_active_ = false;
  this->txn_ = AtTxn{};
  if (cb) {
    cb(ok, response);
  }
}

void DxCt511MqttComponent::check_txn_timeout_() {
  if (!this->txn_active_) {
    return;
  }
  if (millis() - this->txn_.start_ms > this->txn_.timeout_ms) {
    ESP_LOGW(TAG, "AT 指令超时 (%u ms): %s", (unsigned int) this->txn_.timeout_ms,
             this->txn_.command.c_str());
    this->finish_txn_(false);
  }
}

// ---------------------------------------------------------------------------
// 状态采集与 MQTT 发布
// ---------------------------------------------------------------------------

void DxCt511MqttComponent::on_state_change_() {
  this->change_pending_ = true;
  this->change_ms_ = millis();
}

void DxCt511MqttComponent::publish_now() {
  if ((this->tcp_bridge_mode_ == 1 && this->bridge_client_ >= 0) ||
      this->stage_ != Stage::CONNECTED) {
    return;
  }
  this->last_publish_ms_ = millis();
  this->change_pending_ = false;
  this->queue_snapshot_();
  this->start_next_publish_();
}

void DxCt511MqttComponent::handle_connected_() {
  if (this->txn_active_) {
    return;
  }
  const uint32_t now = millis();

  if (now - this->last_publish_ms_ >= this->publish_interval_) {
    this->last_publish_ms_ = now;
    this->change_pending_ = false;
    this->queue_snapshot_();
    this->start_next_publish_();
    return;
  }

  if (this->publish_on_change_ && this->change_pending_ &&
      now - this->change_ms_ >= this->change_debounce_ &&
      now - this->last_publish_ms_ >= this->change_debounce_) {
    this->change_pending_ = false;
    this->last_publish_ms_ = now;
    this->queue_snapshot_();
    this->start_next_publish_();
    return;
  }

  if (now - this->last_status_ms_ >= this->check_interval_) {
    this->last_status_ms_ = now;
    this->enter_stage_(Stage::CHECKING);
    this->send_at_("AT+MQTTSTATU?", "+MQTTSTATU:", 5000,
                   [this](bool ok, const std::string &resp) {
                     if (!ok) {
                       this->begin_reconnect_();
                       return;
                     }
                     const bool up =
                         strip_spaces_(resp).find("+MQTTSTATU:1") !=
                         std::string::npos;
                     this->enter_stage_(Stage::CONNECTED);
                     if (!up) {
                       this->begin_reconnect_();
                     } else {
                       this->last_status_ms_ = millis();
                     }
                   });
  }
}

void DxCt511MqttComponent::enqueue_(const std::string &topic,
                                    const std::string &payload) {
  if (this->pub_queue_.size() >= 16) {
    ESP_LOGW(TAG, "发布队列已满，丢弃最旧消息");
    this->pub_queue_.pop_front();
  }
  this->pub_queue_.push_back({topic, payload});
}

void DxCt511MqttComponent::queue_snapshot_() {
  if (this->publish_mode_ == JSON) {
    std::string payload = "{";
    bool first = true;
    auto append_kv = [&](const std::string &key, const std::string &value) {
      std::string item;
      item.reserve(key.size() + value.size() + 6);
      if (!first) {
        item.push_back(',');
      }
      item.push_back('"');
      item += json_escape_(key);
      item += "\":";
      item += value;
      if (payload.size() + item.size() + 1 > this->max_payload_) {
        return false;
      }
      payload += item;
      first = false;
      return true;
    };

#ifdef USE_SENSOR
    for (auto *s : App.get_sensors()) {
      if (s == nullptr || s->is_internal() || !s->has_state()) {
        continue;
      }
      const float v = s->get_state();
      if (!std::isfinite(v)) {
        continue;
      }
      char buf[32];
      snprintf(buf, sizeof(buf), "%g", static_cast<double>(v));
      if (!append_kv(entity_key_of_(s), buf)) {
        ESP_LOGW(TAG, "JSON 已达 max_payload 上限，本次截断");
        break;
      }
    }
#endif
#ifdef USE_BINARY_SENSOR
    for (auto *b : App.get_binary_sensors()) {
      if (b == nullptr || b->is_internal() || !b->has_state()) {
        continue;
      }
      if (!append_kv(entity_key_of_(b), b->state ? "true" : "false")) {
        ESP_LOGW(TAG, "JSON 已达 max_payload 上限，本次截断");
        break;
      }
    }
#endif
#ifdef USE_TEXT_SENSOR
    for (auto *t : App.get_text_sensors()) {
      if (t == nullptr || t->is_internal() || !t->has_state()) {
        continue;
      }
      if (!append_kv(entity_key_of_(t),
                     "\"" + json_escape_(t->get_state()) + "\"")) {
        ESP_LOGW(TAG, "JSON 已达 max_payload 上限，本次截断");
        break;
      }
    }
#endif
    payload.push_back('}');
    if (!first) {
      this->enqueue_(this->topic_, payload);
    }
  } else {
#ifdef USE_SENSOR
    for (auto *s : App.get_sensors()) {
      if (s == nullptr || s->is_internal() || !s->has_state()) {
        continue;
      }
      const float v = s->get_state();
      if (!std::isfinite(v)) {
        continue;
      }
      char buf[32];
      snprintf(buf, sizeof(buf), "%g", static_cast<double>(v));
      this->enqueue_(this->topic_ + "/" + entity_key_of_(s), buf);
    }
#endif
#ifdef USE_BINARY_SENSOR
    for (auto *b : App.get_binary_sensors()) {
      if (b == nullptr || b->is_internal() || !b->has_state()) {
        continue;
      }
      this->enqueue_(this->topic_ + "/" + entity_key_of_(b),
                     b->state ? "true" : "false");
    }
#endif
#ifdef USE_TEXT_SENSOR
    for (auto *t : App.get_text_sensors()) {
      if (t == nullptr || t->is_internal() || !t->has_state()) {
        continue;
      }
      this->enqueue_(this->topic_ + "/" + entity_key_of_(t), t->get_state());
    }
#endif
  }
}

void DxCt511MqttComponent::start_next_publish_() {
  if (this->stage_ != Stage::CONNECTED || this->txn_active_ ||
      this->pub_queue_.empty()) {
    return;
  }
  const PublishItem item = this->pub_queue_.front();
  if (item.topic.size() > 256 || item.payload.empty() ||
      item.payload.size() > std::min<uint16_t>(this->max_payload_, 4096)) {
    ESP_LOGW(TAG, "消息不合法或超长，跳过 topic='%s' len=%u", item.topic.c_str(),
             static_cast<unsigned>(item.payload.size()));
    this->pub_queue_.pop_front();
    return;
  }

  // 使用 AT+MPUBEX 变长发布：不受 AT+MPUB 的 512 字节限制，且 payload 无需转义引号
  const std::string cmd = "AT+MPUBEX=\"" + escape_at_(item.topic) + "\"," +
                          std::to_string(this->qos_) + "," +
                          (this->retain_ ? "1" : "0") + "," +
                          std::to_string(item.payload.size());

  this->enter_stage_(Stage::PUBLISHING);
  this->status_ = "publishing";
  this->send_at_(
      cmd, "+MPUBEX:SUCCESS", 10000,
      [this](bool ok, const std::string &resp) {
        if (!this->pub_queue_.empty()) {
          this->pub_queue_.pop_front();
        }
        if (ok) {
          this->publish_failures_ = 0;
          ESP_LOGD(TAG, "MQTT 发布成功");
        } else {
          ESP_LOGW(TAG, "MQTT 发布失败: %s", resp.c_str());
          if (++this->publish_failures_ >= 2) {
            this->begin_reconnect_();
            return;
          }
        }
        this->enter_stage_(Stage::CONNECTED);
        this->status_ = "connected";
      },
      "+MPUBEX:FAILURE", true,
      [this, item]() {
        // 收到 '>' 后按声明长度发送原始 payload，不附加 CRLF
        this->write_array(
            reinterpret_cast<const uint8_t *>(item.payload.data()),
            item.payload.size());
        if (this->txn_active_) {
          this->txn_.start_ms = millis();  // 数据发送后重新计时 10s
        }
        ESP_LOGV(TAG, "<< payload (%u bytes)",
                 static_cast<unsigned>(item.payload.size()));
      });
}

// ---------------------------------------------------------------------------
// 字符串处理
// ---------------------------------------------------------------------------

std::string DxCt511MqttComponent::escape_at_(const std::string &s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    if (c == '\r' || c == '\n') {
      continue;
    }
    if (c == '"' || c == '\\') {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  return out;
}

std::string DxCt511MqttComponent::json_escape_(const std::string &s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    const unsigned char uc = static_cast<unsigned char>(c);
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (uc < 0x20) {
          char buf[8];
          snprintf(buf, sizeof(buf), "\\u%04x", uc);
          out += buf;
        } else {
          out.push_back(c);
        }
        break;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// WiFi TCP <-> UART 监听/透传
//   spy    = 只读镜像 UART TX/RX 原始字节，不影响 AT/MQTT 状态机（默认）
//   bridge = 独占双向透传，连接期间暂停 AT 状态机
// ---------------------------------------------------------------------------

void DxCt511MqttComponent::write_array(const uint8_t *data, size_t len) {
  this->mirror_to_tcp_(data, len);
  uart::UARTDevice::write_array(data, len);
}

void DxCt511MqttComponent::write_str(const char *str) {
  if (str != nullptr) {
    this->mirror_to_tcp_(reinterpret_cast<const uint8_t *>(str), std::strlen(str));
  }
  uart::UARTDevice::write_str(str);
}

#ifdef USE_ESP_IDF
void DxCt511MqttComponent::setup_tcp_bridge_() {
  if (this->tcp_bridge_port_ == 0) {
    return;
  }
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    ESP_LOGE(TAG, "TCP UART 监听 socket 创建失败 (errno=%d)", errno);
    return;
  }
  int opt = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_ANY);
  addr.sin_port = htons(this->tcp_bridge_port_);
  if (bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0 ||
      listen(fd, 1) < 0) {
    ESP_LOGE(TAG, "TCP UART 监听端口 %u 失败 (errno=%d)", this->tcp_bridge_port_,
             errno);
    close(fd);
    return;
  }
  fcntl(fd, F_SETFL, O_NONBLOCK);
  this->bridge_server_ = fd;
  ESP_LOGI(TAG, "TCP UART 监听已启动，端口 %u，模式: %s", this->tcp_bridge_port_,
           this->tcp_bridge_mode_ == 0 ? "spy (只读镜像)" : "bridge (双向独占)");
}

void DxCt511MqttComponent::mirror_to_tcp_(const uint8_t *data, size_t len) {
  if (this->tcp_bridge_port_ == 0 || this->tcp_bridge_mode_ != 0 ||
      this->bridge_client_ < 0 || data == nullptr || len == 0) {
    return;
  }
  this->bridge_tx_pending_.append(reinterpret_cast<const char *>(data), len);
  // 限制缓存上限，避免慢客户端拖垮内存
  if (this->bridge_tx_pending_.size() > 8192) {
    this->bridge_tx_pending_.erase(0, this->bridge_tx_pending_.size() - 8192);
  }
}

void DxCt511MqttComponent::flush_tcp_pending_() {
  if (this->bridge_client_ < 0 || this->bridge_tx_pending_.empty()) {
    return;
  }
  ssize_t sent = send(this->bridge_client_, this->bridge_tx_pending_.data(),
                      this->bridge_tx_pending_.size(), 0);
  if (sent > 0) {
    this->bridge_tx_pending_.erase(0, static_cast<size_t>(sent));
  } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
    if (this->tcp_bridge_mode_ == 0) {
      close(this->bridge_client_);
      this->bridge_client_ = -1;
      this->bridge_tx_pending_.clear();
      ESP_LOGI(TAG, "TCP 监听端已断开");
    } else {
      this->close_tcp_bridge_();
    }
  }
}

void DxCt511MqttComponent::loop_tcp_bridge_() {
  const bool spy = (this->tcp_bridge_mode_ == 0);

  // bridge 模式断开后：静默 1s -> 发 +++ 退出透传 -> 恢复 AT/MQTT
  if (!spy && this->bridge_exit_pending_) {
    const uint32_t now = millis();
    if (this->bridge_exit_stage_ == 0 && now >= this->wait_until_ms_) {
      this->write_str("+++");  // 退出透传指令无回车换行
      this->bridge_exit_stage_ = 1;
      this->wait_until_ms_ = now + 1100;
    } else if (this->bridge_exit_stage_ == 1 && now >= this->wait_until_ms_) {
      this->bridge_exit_pending_ = false;
      this->bridge_exit_stage_ = 0;
      this->txn_active_ = false;
      this->txn_ = AtTxn{};
      this->rx_line_.clear();
      this->start_init_();
    }
    return;
  }

  if (this->bridge_client_ < 0) {
    int c = accept(this->bridge_server_, nullptr, nullptr);
    if (c < 0) {
      return;  // EAGAIN：暂无客户端
    }
    fcntl(c, F_SETFL, O_NONBLOCK);
    this->bridge_client_ = c;
    this->bridge_tx_pending_.clear();
    if (spy) {
      ESP_LOGI(TAG, "TCP 监听端已连接，开始镜像 UART TX/RX 原始字节");
    } else {
      this->rx_line_.clear();
      this->txn_active_ = false;
      this->txn_ = AtTxn{};
      this->status_ = "tcp_bridge";
      ESP_LOGI(TAG, "TCP 桥接已连接，开始 UART 双向透传");
    }
    return;
  }

  if (spy) {
    // 只读模式：丢弃客户端发来的数据，顺带检测连接是否断开
    uint8_t buf[64];
    ssize_t n = recv(this->bridge_client_, buf, sizeof(buf), 0);
    if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
      close(this->bridge_client_);
      this->bridge_client_ = -1;
      this->bridge_tx_pending_.clear();
      ESP_LOGI(TAG, "TCP 监听端已断开");
      return;
    }
    this->flush_tcp_pending_();
    return;
  }

  // ---------------- bridge 独占双向透传模式 ----------------
  uint8_t buf[256];
  ssize_t n = recv(this->bridge_client_, buf, sizeof(buf), 0);
  if (n == 0) {
    this->close_tcp_bridge_();
    return;
  }
  if (n > 0) {
    this->write_array(buf, static_cast<size_t>(n));
  } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
    this->close_tcp_bridge_();
    return;
  }

  const size_t take = std::min<size_t>(this->available(), 256);
  for (size_t i = 0; i < take; i++) {
    uint8_t c = 0;
    if (!this->read_byte(&c)) {
      break;
    }
    this->bridge_tx_pending_.push_back(static_cast<char>(c));
  }
  this->flush_tcp_pending_();
}

void DxCt511MqttComponent::close_tcp_bridge_() {
  if (this->bridge_client_ >= 0) {
    close(this->bridge_client_);
    this->bridge_client_ = -1;
  }
  this->bridge_tx_pending_.clear();
  this->bridge_exit_pending_ = true;
  this->bridge_exit_stage_ = 0;
  this->wait_until_ms_ = millis() + 1100;  // +++ 之前需要至少 1s 静默
  ESP_LOGI(TAG, "TCP 桥接断开，正在恢复 AT/MQTT");
}
#else
void DxCt511MqttComponent::setup_tcp_bridge_() {
  if (this->tcp_bridge_port_ != 0) {
    ESP_LOGW(TAG, "TCP UART 监听仅支持 ESP-IDF 框架，已忽略 tcp_bridge_port");
  }
}
void DxCt511MqttComponent::loop_tcp_bridge_() {}
void DxCt511MqttComponent::close_tcp_bridge_() {}
void DxCt511MqttComponent::mirror_to_tcp_(const uint8_t *, size_t) {}
void DxCt511MqttComponent::flush_tcp_pending_() {}
#endif

}  // namespace esphome::dx_ct511_mqtt
