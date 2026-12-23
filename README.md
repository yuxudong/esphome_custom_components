# ESPHOME的external components
---
## xiaomi_lock
蓝牙BLE获取小米智能门锁的状态，需要mac地址和bindkey，具体获得方法请访问bbs.hassbian.com  
<img src="images/xiaomilock.jpg" alt="drawing" width="50%"/>     
yaml格式：
```
external_components:
  - source:
      type: git
      url: https://github.com/yuxudong/esphome_custom_components
    components: [ xiaomi_lock ]
sensor:
  - platform: xiaomi_lock
    id: dongshan
    mac_address: 'xx:xx:xx:xx:xx:xx'
    bindkey: '000102030405060708090a0b0c0d0e0f'
    lockevt:
      name: "Dongshan LockEvt"
    lockevtts:
      name: "Dongshan LockEvtTS"
    doorevt:
      name: "Dongshan DoorEvt"
    doorevtts:
      name: "Dongshan DoorEvtTS"
    battlvl:
      name: "Dongshan BatteryLevel"
    battlvlts:
      name: "Dongshan BatteryLevelTS"
    bioevt:
      name: "Dongshan BIOEvent"
    keyid:
      name: "KeyID"
```

## tds
购自https://item.taobao.com/item.htm?id=611035894936 指令见宝贝详情    
声明本人与该模块无任何商业联系，存在自己需要买了模块然后写了esphome的组件    
yaml格式：    
```    
external_components:
  - source:
      type: git
      url: https://github.com/yuxudong/esphome_custom_components
    components: [ tds ] 
sensor:
  - platform: tds
    send_interval: 1000000
    inputTemperature:
      name: "input Temperature"
    outputTemperature:
      name: "output Temperature"
    inputTDS:
      name: "input TDS"
    outputTDS:
      name: "output TDS"

```    

## dx_ct511_mqtt
DX-PJ14-V1.1（DX-CT511-A 底板 + DX-CT511 4G Cat.1，无定位）的 ESPHome 组件：通过串口 AT 指令驱动 4G 模块内置 MQTT 客户端，把 ESPHome 的 sensor / binary_sensor / text_sensor 状态上报到 MQTT Broker，ESP32 无需 WiFi。支持 TCP 只读旁听 UART 原始通信，以及配合 INA228 做 48V 铅酸 / 52V 锂电库仑计。

详细说明见 [dx_ct511_mqtt.md](dx_ct511_mqtt.md)，完整示例见 [dx_ct511_mqtt_example.yaml](dx_ct511_mqtt_example.yaml) 与 [dx_ct511_mqtt_ina228_example.yaml](dx_ct511_mqtt_ina228_example.yaml)。

yaml格式：
```
external_components:
  - source:
      type: git
      url: https://github.com/yuxudong/esphome_custom_components
    components: [ dx_ct511_mqtt ]

uart:
  id: uart_4g
  tx_pin: GPIO17
  rx_pin: GPIO16
  baud_rate: 115200

dx_ct511_mqtt:
  id: cat1
  uart_id: uart_4g
  mqtt_host: "your.mqtt.broker"
  mqtt_port: 1883
  client_id: "esphome-dx-ct511-gateway"
  topic: "esphome/dx-ct511-gateway/state"
```

