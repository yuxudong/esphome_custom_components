import esphome.codegen as cg
import esphome.config_validation as cv
from esphome.components import uart
from esphome.const import CONF_ID, CONF_UART_ID

DEPENDENCIES = ["uart"]
CODEOWNERS = ["@dx-ct511"]

dx_ct511_mqtt_ns = cg.esphome_ns.namespace("dx_ct511_mqtt")
DxCt511MqttComponent = dx_ct511_mqtt_ns.class_(
    "DxCt511MqttComponent", cg.Component, uart.UARTDevice
)
PublishMode = dx_ct511_mqtt_ns.enum("PublishMode")

CONF_APN = "apn"
CONF_MQTT_HOST = "mqtt_host"
CONF_MQTT_PORT = "mqtt_port"
CONF_MQTT_VERSION = "mqtt_version"
CONF_CLIENT_ID = "client_id"
CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_KEEPALIVE = "keepalive"
CONF_QOS = "qos"
CONF_RETAIN = "retain"
CONF_TOPIC = "topic"
CONF_PUBLISH_MODE = "publish_mode"
CONF_PUBLISH_INTERVAL = "publish_interval"
CONF_PUBLISH_ON_CHANGE = "publish_on_change"
CONF_CHANGE_DEBOUNCE = "change_debounce"
CONF_CHECK_INTERVAL = "check_interval"
CONF_BOOT_DELAY = "boot_delay"
CONF_MAX_PAYLOAD = "max_payload"
CONF_TCP_BRIDGE_PORT = "tcp_bridge_port"
CONF_TCP_BRIDGE_MODE = "tcp_bridge_mode"

TCP_BRIDGE_MODES = {"spy": 0, "bridge": 1}

PUBLISH_MODES = {
    "json": PublishMode.JSON,
    "individual": PublishMode.INDIVIDUAL,
}

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(DxCt511MqttComponent),
        cv.GenerateID(CONF_UART_ID): cv.use_id(uart.UARTComponent),
        cv.Optional(CONF_APN, default=""): cv.string,
        cv.Required(CONF_MQTT_HOST): cv.string,
        cv.Optional(CONF_MQTT_PORT, default=1883): cv.uint16_t,
        # 3 = MQTT 3.1, 4 = MQTT 3.1.1 (DX-CT511 默认/推荐 4)
        cv.Optional(CONF_MQTT_VERSION, default=4): cv.int_range(min=3, max=4),
        cv.Optional(CONF_CLIENT_ID, default=""): cv.string,
        cv.Optional(CONF_USERNAME, default=""): cv.string,
        cv.Optional(CONF_PASSWORD, default=""): cv.string,
        cv.Optional(CONF_KEEPALIVE, default=60): cv.int_range(min=30, max=1800),
        cv.Optional(CONF_QOS, default=0): cv.int_range(min=0, max=2),
        cv.Optional(CONF_RETAIN, default=False): cv.boolean,
        # json 模式：所有实体状态打成一个 JSON 发到该主题
        # individual 模式：每个实体单独发到 <topic>/<object_id>
        cv.Optional(CONF_TOPIC, default="esphome/state"): cv.string,
        cv.Optional(CONF_PUBLISH_MODE, default="json"): cv.enum(
            PUBLISH_MODES, lower=True
        ),
        cv.Optional(CONF_PUBLISH_INTERVAL, default="60s"): cv.positive_time_period_milliseconds,
        cv.Optional(CONF_PUBLISH_ON_CHANGE, default=True): cv.boolean,
        cv.Optional(CONF_CHANGE_DEBOUNCE, default="1s"): cv.positive_time_period_milliseconds,
        cv.Optional(CONF_CHECK_INTERVAL, default="60s"): cv.positive_time_period_milliseconds,
        cv.Optional(CONF_BOOT_DELAY, default="3s"): cv.positive_time_period_milliseconds,
        cv.Optional(CONF_MAX_PAYLOAD, default=4096): cv.int_range(min=64, max=4096),
        # 0 = 关闭；>0 = 在该 TCP 端口监听 UART 通信
        cv.Optional(CONF_TCP_BRIDGE_PORT, default=0): cv.int_range(min=0, max=65535),
        # spy = 只读镜像 UART TX/RX 字节（不影响 AT/MQTT，默认）
        # bridge = 双向独占透传（连接期间暂停 AT/MQTT，断开后发 +++ 恢复）
        cv.Optional(CONF_TCP_BRIDGE_MODE, default="spy"): cv.enum(
            TCP_BRIDGE_MODES, lower=True
        ),
    }
).extend(cv.COMPONENT_SCHEMA).extend(uart.UART_DEVICE_SCHEMA)

FINAL_VALIDATE_SCHEMA = uart.final_validate_device_schema(
    "dx_ct511_mqtt", require_tx=True, require_rx=True
)


async def to_code(config):
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    await uart.register_uart_device(var, config)

    cg.add(var.set_apn(config[CONF_APN]))
    cg.add(var.set_mqtt_host(config[CONF_MQTT_HOST]))
    cg.add(var.set_mqtt_port(config[CONF_MQTT_PORT]))
    cg.add(var.set_mqtt_version(config[CONF_MQTT_VERSION]))
    cg.add(var.set_client_id(config[CONF_CLIENT_ID]))
    cg.add(var.set_username(config[CONF_USERNAME]))
    cg.add(var.set_password(config[CONF_PASSWORD]))
    cg.add(var.set_keepalive(config[CONF_KEEPALIVE]))
    cg.add(var.set_qos(config[CONF_QOS]))
    cg.add(var.set_retain(config[CONF_RETAIN]))
    cg.add(var.set_topic(config[CONF_TOPIC]))
    cg.add(var.set_publish_mode(config[CONF_PUBLISH_MODE]))
    cg.add(var.set_publish_interval(config[CONF_PUBLISH_INTERVAL]))
    cg.add(var.set_publish_on_change(config[CONF_PUBLISH_ON_CHANGE]))
    cg.add(var.set_change_debounce(config[CONF_CHANGE_DEBOUNCE]))
    cg.add(var.set_check_interval(config[CONF_CHECK_INTERVAL]))
    cg.add(var.set_boot_delay(config[CONF_BOOT_DELAY]))
    cg.add(var.set_max_payload(config[CONF_MAX_PAYLOAD]))
    cg.add(var.set_tcp_bridge_port(config[CONF_TCP_BRIDGE_PORT]))
    cg.add(var.set_tcp_bridge_mode(config[CONF_TCP_BRIDGE_MODE]))
