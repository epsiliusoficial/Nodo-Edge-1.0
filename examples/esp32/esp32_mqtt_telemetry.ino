/*
  NODO Edge — ESP32 + DS18B20 read-only telemetry example

  Required Arduino libraries:
    - OneWire
    - DallasTemperature
    - PubSubClient
    - ArduinoJson

  Configure Wi-Fi, broker credentials and the broker CA before use.
  This sketch only publishes sensor telemetry. It has no actuator code.
*/

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <PubSubClient.h>
#include <OneWire.h>
#include <DallasTemperature.h>
#include <ArduinoJson.h>
#include <time.h>

// --------------------- USER CONFIGURATION ---------------------
static const char* WIFI_SSID = "REPLACE_WITH_WIFI_NAME";
static const char* WIFI_PASSWORD = "REPLACE_WITH_WIFI_PASSWORD";

static const char* MQTT_HOST = "mqtt.example.com";
static const uint16_t MQTT_PORT = 8883;
static const char* MQTT_USERNAME = "nodo-esp32-lab";
static const char* MQTT_PASSWORD = "REPLACE_WITH_DEVICE_PASSWORD";
static const char* DEVICE_ID = "esp32-lab-01";
static const int SENSOR_PIN = 4;  // DS18B20 data pin; wire according to its datasheet.

// Paste the issuing root CA certificate of your MQTT broker here.
// Do not replace this with setInsecure(): TLS certificate verification is required.
static const char* BROKER_ROOT_CA = R"CERT(
-----BEGIN CERTIFICATE-----
REPLACE_WITH_REAL_BROKER_ROOT_CA_CERTIFICATE
-----END CERTIFICATE-----
)CERT";

static const unsigned long PUBLISH_INTERVAL_MS = 5000;
// --------------------------------------------------------------

WiFiClientSecure secureClient;
PubSubClient mqttClient(secureClient);
OneWire oneWire(SENSOR_PIN);
DallasTemperature temperatureSensor(&oneWire);
unsigned long lastPublishMs = 0;
bool clockReady = false;

String telemetryTopic() {
  return String("nodo/v1/devices/") + DEVICE_ID + "/telemetry";
}

bool ensureClock() {
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  time_t now = time(nullptr);
  const unsigned long started = millis();
  while (now < 1700000000 && millis() - started < 20000) {
    delay(300);
    now = time(nullptr);
  }
  return now >= 1700000000;
}

bool isoTimestamp(char* output, size_t outputSize) {
  const time_t now = time(nullptr);
  if (now < 1700000000) return false;
  struct tm utcTime;
  if (gmtime_r(&now, &utcTime) == nullptr) return false;
  return strftime(output, outputSize, "%Y-%m-%dT%H:%M:%SZ", &utcTime) > 0;
}

void connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return;
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("Connecting to Wi-Fi");
  const unsigned long started = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - started < 30000) {
    delay(500);
    Serial.print(".");
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.print("Wi-Fi connected; IP: ");
    Serial.println(WiFi.localIP());
  }
}

void connectMqtt() {
  if (!clockReady) return;  // TLS certificate validation requires a synchronized clock.
  while (!mqttClient.connected()) {
    connectWiFi();
    if (WiFi.status() != WL_CONNECTED) {
      delay(3000);
      continue;
    }
    const String clientId = String("nodo-") + DEVICE_ID;
    Serial.print("Connecting to MQTT broker...");
    if (mqttClient.connect(clientId.c_str(), MQTT_USERNAME, MQTT_PASSWORD)) {
      Serial.println("connected (publisher is telemetry-only)");
    } else {
      Serial.print("failed, state=");
      Serial.println(mqttClient.state());
      delay(3000);
    }
  }
}

bool publishTelemetry() {
  char timestamp[32];
  if (!isoTimestamp(timestamp, sizeof(timestamp))) {
    Serial.println("Clock not synchronized; refusing to publish a timestamp-less reading.");
    return false;
  }

  temperatureSensor.requestTemperatures();
  const float temperatureC = temperatureSensor.getTempCByIndex(0);
  const bool sensorOk = temperatureC != DEVICE_DISCONNECTED_C && isfinite(temperatureC)
                        && temperatureC >= -55.0f && temperatureC <= 125.0f;

  StaticJsonDocument<384> document;
  document["schema_version"] = "1.0";
  document["device_id"] = DEVICE_ID;
  document["observed_at"] = timestamp;
  document["quality"] = sensorOk ? "good" : "bad";
  JsonObject values = document.createNestedObject("values");
  values["sensor_ok"] = sensorOk;
  if (sensorOk) values["temperature_c"] = temperatureC;

  char payload[384];
  const size_t length = serializeJson(document, payload, sizeof(payload));
  if (length == 0 || length >= sizeof(payload)) {
    Serial.println("Telemetry JSON did not fit in the configured buffer.");
    return false;
  }

  const String topic = telemetryTopic();
  const bool published = mqttClient.publish(topic.c_str(), payload, false);  // retain=false
  if (published) {
    Serial.print("Published ");
    Serial.print(topic);
    Serial.print(" ");
    Serial.println(payload);
  } else {
    Serial.println("MQTT telemetry publish failed.");
  }
  return published;
}

void setup() {
  Serial.begin(115200);
  temperatureSensor.begin();

  secureClient.setCACert(BROKER_ROOT_CA);
  mqttClient.setServer(MQTT_HOST, MQTT_PORT);
  mqttClient.setKeepAlive(45);
  mqttClient.setSocketTimeout(5);
  mqttClient.setBufferSize(1024);

  connectWiFi();
  if (WiFi.status() == WL_CONNECTED) {
    clockReady = ensureClock();
    if (!clockReady) Serial.println("NTP time synchronization failed; MQTT TLS will not be started.");
  }
  connectMqtt();
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) connectWiFi();
  if (!clockReady && WiFi.status() == WL_CONNECTED) clockReady = ensureClock();
  if (!clockReady) {
    delay(1000);
    return;
  }
  if (!mqttClient.connected()) connectMqtt();
  mqttClient.loop();

  const unsigned long now = millis();
  if (now - lastPublishMs >= PUBLISH_INTERVAL_MS) {
    lastPublishMs = now;
    publishTelemetry();
  }
}
