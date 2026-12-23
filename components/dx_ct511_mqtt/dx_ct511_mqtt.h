#pragma once

#include "esphome/core/component.h"
#include "esphome/core/helpers.h"
#include "esphome/components/uart/uart.h"
#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif
#ifdef USE_BINARY_SENSOR
#include "esphome/components/binary_sensor/binary_sensor.h"
#endif
#ifdef USE_TEXT_SENSOR
#include "esphome/components/text_sensor/text_sensor.h"
#endif

#include <cctype>
#include <deque>
#include <functional>
#include <string>
#include <type_traits>
#include <utility>

namespace esphome::dx_ct511_mqtt {

// 使用非 class enum，以匹配 ESPHome codegen 生成的 dx_ct511_mqtt::JSON / INDIVIDUAL
enum PublishMode : uint8_t {
  JSON = 0,        ///< 所有实体状态打包成一条 JSON 消息
  INDIVIDUAL = 1,  ///< 每个实体单独发一条消息
};

struct PublishItem {
  std::string topic;
  std::string payload;
};

/// 用于兼容不同 ESPHome 版本的 object_id 访问接口
template<typename T, typename = void>
struct HasObjectIdTo : std::false_type {};

template<typename T>
struct HasObjectIdTo<
    T, std::void_t<decltype(std::declval<const T &>().write_object_id_to(
           static_cast<char *>(nullptr), static_cast<size_t>(0)))>>
    : std::true_type {};

/**
 * DX-PJ14-V1.1（DX-CT511-A 底板 + DX-CT511 4G Cat.1 模块，无 GNSS）MQTT 上报组件。
 *
 * ESP32 只负责采集本地传感器，通过 UART 发送 AT 指令，由 4G 模块内置的 MQTT 客户端
 * 完成联网与发布，因此 ESP32 无需 WiFi 或 ESPHome 的 mqtt 组件。
 */
class DxCt511MqttComponent : public Component, public uart::UARTDevice {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::LATE; }

  void set_apn(const std::string &apn) { this->apn_ = apn; }
  void set_mqtt_host(const std::string &host) { this->host_ = host; }
  void set_mqtt_port(uint16_t port) { this->port_ = port; }
  void set_mqtt_version(uint8_t version) { this->mqtt_version_ = version; }
  void set_client_id(const std::string &id) { this->client_id_ = id; }
  void set_username(const std::string &user) { this->username_ = user; }
  void set_password(const std::string &pass) { this->password_ = pass; }
  void set_keepalive(uint16_t keepalive) { this->keepalive_ = keepalive; }
  void set_qos(uint8_t qos) { this->qos_ = qos; }
  void set_retain(bool retain) { this->retain_ = retain; }
  void set_topic(const std::string &topic) { this->topic_ = topic; }
  void set_publish_mode(PublishMode mode) { this->publish_mode_ = mode; }
  void set_publish_interval(uint32_t ms) { this->publish_interval_ = ms; }
  void set_publish_on_change(bool enable) { this->publish_on_change_ = enable; }
  void set_change_debounce(uint32_t ms) { this->change_debounce_ = ms; }
  void set_check_interval(uint32_t ms) { this->check_interval_ = ms; }
  void set_boot_delay(uint32_t ms) { this->boot_delay_ = ms; }
  void set_max_payload(uint16_t bytes) { this->max_payload_ = bytes; }
  void set_tcp_bridge_port(uint16_t port) { this->tcp_bridge_port_ = port; }
  void set_tcp_bridge_mode(uint8_t mode) { this->tcp_bridge_mode_ = mode; }

  // 隐藏基类同名方法，在 spy 模式下把 TX 字节镜像给 TCP 监听端
  void write_array(const uint8_t *data, size_t len);
  void write_str(const char *str);

  /// MQTT 会话是否有效（发布/心跳等临时事务期间仍保持 true）
  bool is_connected() const { return this->mqtt_connected_; }
  bool is_bridged() const { return this->bridge_client_ >= 0; }
  const std::string &get_status() const { return this->status_; }

  /// 手动触发一次全量上报（可在 lambda 中调用 id(cat1).publish_now();）
  void publish_now();

 protected:
  enum class Stage : uint8_t {
    BOOT_WAIT,      ///< 等待模块启动完成
    INIT,           ///< 顺序执行 AT 初始化链
    CONNECTED,      ///< MQTT 已连接，等待定时/变化触发
    PUBLISHING,     ///< 正在执行 AT+MPUBEX
    CHECKING,       ///< 正在执行 AT+MQTTSTATU?
    RECONNECTING,   ///< 断开并释放 MQTT 资源后重连
  };

  using AtCallback = std::function<void(bool ok, const std::string &response)>;

  struct AtTxn {
    std::string command;
    std::string success_tok;
    std::string fail_tok;
    uint32_t timeout_ms{5000};
    uint32_t start_ms{0};
    bool expect_prompt{false};
    bool prompt_received{false};
    bool echo_seen{false};
    std::string response;
    AtCallback callback;
    std::function<void()> prompt_callback;
  };

  void enter_stage_(Stage stage);
  void start_init_();
  void run_init_step_();
  void init_failed_(const std::string &reason);
  void on_connected_();
  void begin_reconnect_();
  void run_reconnect_step_();

  void send_at_(const std::string &command, const std::string &success_tok,
                uint32_t timeout_ms, AtCallback callback,
                const std::string &fail_tok = "ERROR",
                bool expect_prompt = false,
                std::function<void()> prompt_callback = nullptr);
  void read_uart_();
  void handle_line_(const std::string &line);
  void finish_txn_(bool ok);
  void check_txn_timeout_();

  void handle_connected_();
  void queue_snapshot_();
  void enqueue_(const std::string &topic, const std::string &payload);
  void start_next_publish_();
  void on_state_change_();

  void setup_tcp_bridge_();
  void loop_tcp_bridge_();
  void close_tcp_bridge_();
  void mirror_to_tcp_(const uint8_t *data, size_t len);
  void flush_tcp_pending_();

  static std::string escape_at_(const std::string &s);
  static std::string json_escape_(const std::string &s);

  // 配置
  std::string apn_{};
  std::string host_{};
  uint16_t port_{1883};
  uint8_t mqtt_version_{4};
  std::string client_id_{};
  std::string username_{};
  std::string password_{};
  uint16_t keepalive_{60};
  uint8_t qos_{0};
  bool retain_{false};
  std::string topic_{"esphome/state"};
  PublishMode publish_mode_{PublishMode::JSON};
  uint32_t publish_interval_{60000};
  bool publish_on_change_{true};
  uint32_t change_debounce_{1000};
  uint32_t check_interval_{60000};
  uint32_t boot_delay_{3000};
  uint16_t max_payload_{4096};
  uint16_t tcp_bridge_port_{0};
  uint8_t tcp_bridge_mode_{0};  // 0 = spy（只读镜像），1 = bridge（独占透传）

  // WiFi TCP <-> UART 桥接状态（仅 ESP-IDF 平台启用）
  int bridge_server_{-1};
  int bridge_client_{-1};
  std::string bridge_tx_pending_{};
  bool bridge_exit_pending_{false};
  uint8_t bridge_exit_stage_{0};

  // 预生成的 AT 命令
  std::string mconfig_cmd_{};
  std::string mipstart_cmd_{};
  std::string mconnect_cmd_{};

  // 运行状态
  Stage stage_{Stage::BOOT_WAIT};
  bool mqtt_connected_{false};  ///< 仅由真正连接/断线改变，不受 PUBLISHING/CHECKING 影响
  uint32_t stage_start_ms_{0};
  uint32_t wait_until_ms_{0};
  uint8_t init_step_{0};
  uint8_t reconnect_step_{0};
  uint8_t init_failures_{0};
  uint8_t publish_failures_{0};
  uint32_t last_publish_ms_{0};
  uint32_t last_status_ms_{0};
  bool change_pending_{false};
  uint32_t change_ms_{0};
  std::string status_{"booting"};
  std::string rx_line_{};
  bool txn_active_{false};
  AtTxn txn_{};
  std::deque<PublishItem> pub_queue_{};
};

}  // namespace esphome::dx_ct511_mqtt
