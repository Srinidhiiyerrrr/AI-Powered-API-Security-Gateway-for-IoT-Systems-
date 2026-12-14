/*
  ESP32 IoT Security Platform Client
  ------------------------------------
  - Reads sensors (edit SENSOR SETUP below to match your hardware)
  - Authenticates once via /auth/token using its API key
  - Sends telemetry to /device/data using the returned JWT
  - Automatically re-authenticates when the JWT expires

  Fill in WIFI_SSID / WIFI_PASSWORD / GATEWAY_HOST / DEVICE_ID / API_KEY
  below to match configs/device_config.yaml on the gateway.

  This is the ESP32 version -- uses WiFi.h / HTTPClient.h (built into the
  ESP32 Arduino core), NOT ESP8266WiFi.h / ESP8266HTTPClient.h, which only
  exist for ESP8266 boards and will fail to compile on ESP32.
*/

#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

// ---------------- WiFi / Gateway Config ----------------
const char* WIFI_SSID     = "YOUR_WIFI_SSID";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

// Your laptop's LAN IP running the gateway (not 127.0.0.1 -- that means
// "this device itself" from the ESP32's point of view)
const char* GATEWAY_HOST  = "http://192.168.1.100:9000";

// ---------------- Device Identity ----------------
const char* DEVICE_ID         = "device1";       // must match device_config.yaml
const char* API_KEY           = "KEY123";         // must match device_config.yaml
const char* CHIP_ID           = "ESP32_001";      // must match fingerprint.chip_id
                                                    // in configs/device_config.yaml
const char* FIRMWARE_VERSION  = "1.0.0";          // must match fingerprint.firmware_version

// ---------------- Sensor Setup ----------------
// Replace with your actual sensor reads (DHT22, MQ-2, BMP280, etc).
// Any field you don't have a sensor for -- just omit it from the JSON,
// the gateway skips validation for sensors that aren't present.
// ESP32 ADC pins: use GPIO34-39 (input-only, safest for analogRead).
float readTemperature() { return 25.0 + random(-20, 20) / 10.0; }
float readHumidity()    { return 45.0 + random(-50, 50) / 10.0; }
int   readGasLevel()    { return 100 + random(-30, 30); }
float readBatteryVoltage() { return analogRead(34) * (4.2 / 4095.0); } // ESP32 ADC is 12-bit (0-4095), not 10-bit like ESP8266

// ---------------- Timing ----------------
const unsigned long SEND_INTERVAL_MS = 5000;
unsigned long lastSendTime = 0;

// ---------------- Auth State ----------------
String jwtToken = "";
unsigned long tokenIssuedAt = 0;
const unsigned long TOKEN_LIFETIME_MS = 55UL * 60UL * 1000UL; // refresh a bit before the 1hr server-side expiry

void connectWiFi() {
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("Connecting to WiFi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nConnected. IP: " + WiFi.localIP().toString());
}

bool fetchToken() {
  HTTPClient http;

  String url = String(GATEWAY_HOST) + "/auth/token";
  http.begin(url);
  http.addHeader("Content-Type", "application/json");

  StaticJsonDocument<128> reqDoc;
  reqDoc["device_id"] = DEVICE_ID;
  reqDoc["api_key"] = API_KEY;

  String body;
  serializeJson(reqDoc, body);

  int code = http.POST(body);

  if (code != 200) {
    Serial.printf("Token request failed, HTTP code: %d\n", code);
    http.end();
    return false;
  }

  String response = http.getString();
  http.end();

  StaticJsonDocument<512> respDoc;
  DeserializationError err = deserializeJson(respDoc, response);
  if (err) {
    Serial.println("Failed to parse token response");
    return false;
  }

  if (respDoc["status"] != "success") {
    Serial.println("Token request rejected: " + response);
    return false;
  }

  jwtToken = respDoc["token"].as<String>();
  tokenIssuedAt = millis();
  Serial.println("Got new JWT token.");
  return true;
}

void sendTelemetry() {
  if (jwtToken == "" || millis() - tokenIssuedAt > TOKEN_LIFETIME_MS) {
    if (!fetchToken()) {
      Serial.println("Skipping this cycle -- no valid token.");
      return;
    }
  }

  HTTPClient http;

  String url = String(GATEWAY_HOST) + "/device/data";
  http.begin(url);
  http.addHeader("Content-Type", "application/json");
  http.addHeader("Authorization", "Bearer " + jwtToken);

  StaticJsonDocument<256> doc;
  doc["device_id"] = DEVICE_ID;
  doc["chip_id"] = CHIP_ID;
  doc["firmware_version"] = FIRMWARE_VERSION;
  doc["temperature"] = readTemperature();
  doc["humidity"] = readHumidity();
  doc["gas"] = readGasLevel();
  doc["battery"] = readBatteryVoltage();

  String body;
  serializeJson(doc, body);

  int code = http.POST(body);
  String response = http.getString();
  http.end();

  Serial.printf("POST /device/data -> HTTP %d: %s\n", code, response.c_str());

  // if auth failed (e.g. token expired early / revoked), force a fresh
  // token on the next cycle instead of retrying with a stale one
  if (code == 401 || (code == 200 && response.indexOf("Authentication failed") != -1)) {
    jwtToken = "";
  }
}

void setup() {
  Serial.begin(115200);
  randomSeed(analogRead(34));
  connectWiFi();
  fetchToken();
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) {
    connectWiFi();
  }

  if (millis() - lastSendTime >= SEND_INTERVAL_MS) {
    sendTelemetry();
    lastSendTime = millis();
  }
}
