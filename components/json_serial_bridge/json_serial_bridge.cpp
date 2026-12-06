#include "json_serial_bridge.h"

#include "esphome/core/application.h"
#include "esphome/core/entity_base.h"
#include "esphome/core/hal.h"
#include "esphome/core/log.h"
// 不能依赖 USE_UART 宏：部分 ESPHome 版本不会为 uart 总线定义它。
#include "esphome/components/uart/uart_component.h"

#include <cmath>
#include <cstdio>
#include <string>
#include <type_traits>
#include <utility>

namespace esphome {
namespace json_serial_bridge {

static const char *const TAG = "json_serial_bridge";

// ---------------------------------------------------------------------------
// 兼容层：ESPHome 2026.x 起把 get_name()/get_object_id()/get_unit_of_measurement()
// 改成了零拷贝的 write_*_to()/get_*_ref() 形式。这里用编译期探测同时支持新旧 API。
// ---------------------------------------------------------------------------
template <typename...>
struct make_void {
  using type = void;
};
template <typename... Ts>
using void_t = typename make_void<Ts...>::type;

template <typename T, typename = void>
struct has_write_name_to : std::false_type {};
template <typename T>
struct has_write_name_to<
    T, void_t<decltype(std::declval<const T &>().write_name_to(static_cast<char *>(nullptr), size_t(0)))>>
    : std::true_type {};

template <typename T, typename = void>
struct has_write_object_id_to : std::false_type {};
template <typename T>
struct has_write_object_id_to<
    T, void_t<decltype(std::declval<const T &>().write_object_id_to(static_cast<char *>(nullptr), size_t(0)))>>
    : std::true_type {};

template <typename T, typename = void>
struct has_uom_ref : std::false_type {};
template <typename T>
struct has_uom_ref<T, void_t<decltype(std::declval<const T &>().get_unit_of_measurement_ref())>> : std::true_type {};

template <typename T>
typename std::enable_if<has_write_name_to<T>::value, std::string>::type entity_name_(const T *entity) {
  char buf[256];
  entity->write_name_to(buf, sizeof(buf));
  return std::string(buf);
}
template <typename T>
typename std::enable_if<!has_write_name_to<T>::value, std::string>::type entity_name_(const T *entity) {
  return entity->get_name();
}

template <typename T>
typename std::enable_if<has_write_object_id_to<T>::value, std::string>::type entity_id_(const T *entity) {
  char buf[160];
  entity->write_object_id_to(buf, sizeof(buf));
  return std::string(buf);
}
template <typename T>
typename std::enable_if<!has_write_object_id_to<T>::value, std::string>::type entity_id_(const T *entity) {
  return entity->get_object_id();
}

template <typename T>
typename std::enable_if<has_uom_ref<T>::value, std::string>::type entity_uom_(const T *entity) {
  return entity->get_unit_of_measurement_ref().str();
}
template <typename T>
typename std::enable_if<!has_uom_ref<T>::value, std::string>::type entity_uom_(const T *entity) {
  return entity->get_unit_of_measurement();
}

static std::string entity_key_(const EntityBase *entity) {
  std::string key = entity_id_(entity);
  if (key.empty())
    key = entity_name_(entity);
  if (key.empty())
    key = "unknown";
  return key;
}

template <typename T>
static bool should_include_(const T *entity, bool include_internal, bool include_unavailable) {
  return entity != nullptr && (include_internal || !entity->is_internal()) &&
         (include_unavailable || entity->has_state());
}

static void append_json_string_(std::string &out, const std::string &value) {
  out += '"';
  for (unsigned char c : value) {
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
        if (c < 0x20) {
          char buf[8];
          snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
          out += buf;
        } else {
          out += static_cast<char>(c);
        }
    }
  }
  out += '"';
}

static void append_number_(std::string &out, float value) {
  if (!std::isfinite(value)) {
    out += "null";
    return;
  }
  char buf[32];
  snprintf(buf, sizeof(buf), "%.7g", static_cast<double>(value));
  out += buf;
}

static void append_common_(std::string &out, const EntityBase *entity) {
  out += "\"name\":";
  append_json_string_(out, entity_name_(entity));
  out += ",\"state\":";
  append_json_string_(out, entity->has_state() ? "ok" : "unavailable");
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------
void JsonSerialBridge::setup() {
  this->last_publish_ = millis();
  ESP_LOGCONFIG(TAG, "Runtime sensor JSON bridge ready");
}

void JsonSerialBridge::dump_config() {
  ESP_LOGCONFIG(TAG, "JSON Serial Bridge:");
  ESP_LOGCONFIG(TAG, "  Update interval: %u ms", this->update_interval_);
  ESP_LOGCONFIG(TAG, "  Include internal: %s", YESNO(this->include_internal_));
  ESP_LOGCONFIG(TAG, "  Include unavailable: %s", YESNO(this->include_unavailable_));
  ESP_LOGCONFIG(TAG, "  Binary sensors: %s", YESNO(this->include_binary_sensors_));
  ESP_LOGCONFIG(TAG, "  Text sensors: %s", YESNO(this->include_text_sensors_));
}

void JsonSerialBridge::loop() {
  const uint32_t now = millis();
  if (now - this->last_publish_ < this->update_interval_)
    return;
  this->last_publish_ = now;
  this->publish_();
}

void JsonSerialBridge::publish_() {
  if (this->uart_ == nullptr)
    return;

  std::string out;
  out.reserve(512);

  out += "{\"ts\":";
  out += std::to_string(millis());

  // ---- 数值传感器：App.get_sensors() 由 ESPHome 在 setup() 前自动填好 ----
  out += ",\"sensors\":{";
  bool first = true;
#ifdef USE_SENSOR
  for (auto *sensor : App.get_sensors()) {
    if (!should_include_(sensor, this->include_internal_, this->include_unavailable_))
      continue;
    if (!first)
      out += ',';
    first = false;

    append_json_string_(out, entity_key_(sensor));
    out += ":{";
    append_common_(out, sensor);
    out += ",\"value\":";
    if (sensor->has_state())
      append_number_(out, sensor->get_state());
    else
      out += "null";
    out += ",\"unit\":";
    append_json_string_(out, entity_uom_(sensor));
    out += '}';
  }
#endif
  out += '}';

  // ---- 二进制传感器 ----
  out += ",\"binary_sensors\":{";
  first = true;
#ifdef USE_BINARY_SENSOR
  if (this->include_binary_sensors_) {
    for (auto *binary : App.get_binary_sensors()) {
      if (!should_include_(binary, this->include_internal_, this->include_unavailable_))
        continue;
      if (!first)
        out += ',';
      first = false;

      append_json_string_(out, entity_key_(binary));
      out += ":{";
      append_common_(out, binary);
      out += ",\"value\":";
      if (binary->has_state())
        out += binary->state ? "true" : "false";
      else
        out += "null";
      out += '}';
    }
  }
#endif
  out += '}';

  // ---- 文本传感器 ----
  out += ",\"text_sensors\":{";
  first = true;
#ifdef USE_TEXT_SENSOR
  if (this->include_text_sensors_) {
    for (auto *text : App.get_text_sensors()) {
      if (!should_include_(text, this->include_internal_, this->include_unavailable_))
        continue;
      if (!first)
        out += ',';
      first = false;

      append_json_string_(out, entity_key_(text));
      out += ":{";
      append_common_(out, text);
      out += ",\"value\":";
      if (text->has_state())
        append_json_string_(out, text->get_state());
      else
        out += "null";
      out += '}';
    }
  }
#endif
  out += '}';
  out += '}';

  if (this->append_newline_)
    out += '\n';

  this->uart_->write_str(out.c_str());
}

}  // namespace json_serial_bridge
}  // namespace esphome
