import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import uart
from esphome.const import CONF_ID, CONF_UPDATE_INTERVAL

# 让三类实体列表在生成的固件中一定存在，即使 YAML 里暂时只配置了其中一类
AUTO_LOAD = ["sensor", "binary_sensor", "text_sensor"]
DEPENDENCIES = ["uart"]

CONF_UART_ID = "uart_id"
CONF_INCLUDE_INTERNAL = "include_internal"
CONF_INCLUDE_UNAVAILABLE = "include_unavailable"
CONF_INCLUDE_BINARY_SENSORS = "include_binary_sensors"
CONF_INCLUDE_TEXT_SENSORS = "include_text_sensors"
CONF_APPEND_NEWLINE = "append_newline"

json_serial_bridge_ns = cg.esphome_ns.namespace("json_serial_bridge")
JsonSerialBridge = json_serial_bridge_ns.class_("JsonSerialBridge", cg.Component)

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(JsonSerialBridge),
        cv.Required(CONF_UART_ID): cv.use_id(uart.UARTComponent),
        cv.Optional(CONF_UPDATE_INTERVAL, default="10s"): cv.positive_time_period_milliseconds,
        cv.Optional(CONF_INCLUDE_INTERNAL, default=False): cv.boolean,
        cv.Optional(CONF_INCLUDE_UNAVAILABLE, default=True): cv.boolean,
        cv.Optional(CONF_INCLUDE_BINARY_SENSORS, default=True): cv.boolean,
        cv.Optional(CONF_INCLUDE_TEXT_SENSORS, default=True): cv.boolean,
        cv.Optional(CONF_APPEND_NEWLINE, default=True): cv.boolean,
    }
).extend(cv.COMPONENT_SCHEMA)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)

    parent = await cg.get_variable(config[CONF_UART_ID])
    cg.add(var.set_uart(parent))
    cg.add(var.set_update_interval(config[CONF_UPDATE_INTERVAL]))
    cg.add(var.set_include_internal(config[CONF_INCLUDE_INTERNAL]))
    cg.add(var.set_include_unavailable(config[CONF_INCLUDE_UNAVAILABLE]))
    cg.add(var.set_include_binary_sensors(config[CONF_INCLUDE_BINARY_SENSORS]))
    cg.add(var.set_include_text_sensors(config[CONF_INCLUDE_TEXT_SENSORS]))
    cg.add(var.set_append_newline(config[CONF_APPEND_NEWLINE]))
