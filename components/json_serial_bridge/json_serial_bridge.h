#pragma once

#include "esphome/core/component.h"
#include "esphome/core/defines.h"

#ifdef USE_SENSOR
#include "esphome/components/sensor/sensor.h"
#endif
#ifdef USE_BINARY_SENSOR
#include "esphome/components/binary_sensor/binary_sensor.h"
#endif
#ifdef USE_TEXT_SENSOR
#include "esphome/components/text_sensor/text_sensor.h"
#endif
#include "esphome/components/uart/uart_component.h"

#include <cstdint>
#include <string>

namespace esphome {
namespace json_serial_bridge {

/**
 * 运行时自动遍历 App 中注册的所有实体（sensor / binary_sensor / text_sensor），
 * 序列化为一行 JSON 并写到指定 UART。不需要在 YAML 里逐个列出传感器。
 */
class JsonSerialBridge : public Component {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::LATE; }

  void set_uart(uart::UARTComponent *uart) { this->uart_ = uart; }
  void set_update_interval(uint32_t ms) { this->update_interval_ = ms; }
  void set_include_internal(bool value) { this->include_internal_ = value; }
  void set_include_unavailable(bool value) { this->include_unavailable_ = value; }
  void set_include_binary_sensors(bool value) { this->include_binary_sensors_ = value; }
  void set_include_text_sensors(bool value) { this->include_text_sensors_ = value; }
  void set_append_newline(bool value) { this->append_newline_ = value; }

 protected:
  void publish_();

  uart::UARTComponent *uart_{nullptr};
  uint32_t update_interval_{10000};
  uint32_t last_publish_{0};
  bool include_internal_{false};
  bool include_unavailable_{true};
  bool include_binary_sensors_{true};
  bool include_text_sensors_{true};
  bool append_newline_{true};
};

}  // namespace json_serial_bridge
}  // namespace esphome
