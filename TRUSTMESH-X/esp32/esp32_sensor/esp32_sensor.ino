#include <WiFi.h>
#include <HTTPClient.h>
#include <DHT.h>
#include "mbedtls/md.h"

const char* WIFI_SSID     = "Galaxy A14 5G 273E";
const char* WIFI_PASSWORD = "pavitra_3";
const char* GATEWAY_URL   = "http://172.29.64.1:8505/api/telemetry";
const char* DEVICE_ID     = "ESP32-NODE-004";
const char* HMAC_SECRET   = "esp32-room1-secret-2026";

#define DHTPIN  4
#define DHTTYPE DHT11
#define SEND_INTERVAL_MS 5000

DHT dht(DHTPIN, DHTTYPE);
unsigned long sequenceNumber = 1;

String computeHmacSha256(const String& message, const char* secret) {
  byte hmacResult[32];
  const mbedtls_md_info_t* mdInfo = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (mdInfo == nullptr) return "";

  unsigned char keyBlock[64] = {0};
  size_t secretLength = strlen(secret);
  if (secretLength > sizeof(keyBlock)) secretLength = sizeof(keyBlock);
  memcpy(keyBlock, secret, secretLength);

  unsigned char innerPad[64];
  unsigned char outerPad[64];
  for (int i = 0; i < 64; i++) {
    innerPad[i] = keyBlock[i] ^ 0x36;
    outerPad[i] = keyBlock[i] ^ 0x5c;
  }

  unsigned char innerHash[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  if (mbedtls_md_setup(&ctx, mdInfo, 0) != 0) return "";
  if (mbedtls_md_starts(&ctx) != 0) return "";
  if (mbedtls_md_update(&ctx, innerPad, sizeof(innerPad)) != 0) return "";
  if (mbedtls_md_update(&ctx, (const unsigned char*)message.c_str(), message.length()) != 0) return "";
  if (mbedtls_md_finish(&ctx, innerHash) != 0) return "";
  if (mbedtls_md_starts(&ctx) != 0) return "";
  if (mbedtls_md_update(&ctx, outerPad, sizeof(outerPad)) != 0) return "";
  if (mbedtls_md_update(&ctx, innerHash, sizeof(innerHash)) != 0) return "";
  if (mbedtls_md_finish(&ctx, hmacResult) != 0) return "";
  mbedtls_md_free(&ctx);

  String hexStr = "";
  hexStr.reserve(64);
  for (int i = 0; i < 32; i++) {
    if (hmacResult[i] < 16) hexStr += "0";
    hexStr += String(hmacResult[i], HEX);
  }
  hexStr.toLowerCase();
  return hexStr;
}

void connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return;
  Serial.print("[TRUSTMESH-X] Connecting to WiFi");
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  int attempts = 0;
  while (WiFi.status() != WL_CONNECTED && attempts < 20) {
    delay(500);
    Serial.print(".");
    attempts++;
  }
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println("\n[TRUSTMESH-X] WiFi connected. IP: " + WiFi.localIP().toString());
  } else {
    Serial.println("\n[TRUSTMESH-X] WiFi connection failed; will retry.");
  }
}

void setup() {
  Serial.begin(115200);
  delay(1000);
  dht.begin();
  connectWiFi();
  Serial.println("[TRUSTMESH-X] ESP32 DHT11 Authenticated Node Ready.");
}

void loop() {
  connectWiFi();

  float humidity = dht.readHumidity();
  float temperature = dht.readTemperature();

  if (isnan(humidity) || isnan(temperature)) {
    Serial.println("[ERROR] Failed to read from DHT11 sensor!");
    delay(2000);
    return;
  }

  unsigned long ts = millis() / 1000;

  
  char canonicalBuf[160];
  snprintf(
    canonicalBuf,
    sizeof(canonicalBuf),
    "%s|%lu|%.2f|%.2f|%lu",
    DEVICE_ID,
    sequenceNumber,
    temperature,
    humidity,
    ts
  );
  String canonicalMsg = String(canonicalBuf);
  String signature = computeHmacSha256(canonicalMsg, HMAC_SECRET);

  
  String jsonPayload = "{";
  jsonPayload += "\"device_id\":\"" + String(DEVICE_ID) + "\",";
  jsonPayload += "\"sequence\":" + String(sequenceNumber) + ",";
  jsonPayload += "\"temperature\":" + String(temperature, 2) + ",";
  jsonPayload += "\"humidity\":" + String(humidity, 2) + ",";
  jsonPayload += "\"timestamp\":" + String(ts) + ",";
  jsonPayload += "\"hmac\":\"" + signature + "\"";
  jsonPayload += "}";

  Serial.println("[TELEMETRY] " + jsonPayload);

  if (WiFi.status() == WL_CONNECTED) {
    HTTPClient http;
    http.begin(GATEWAY_URL);
    http.addHeader("Content-Type", "application/json");
    int httpCode = http.POST(jsonPayload);
    Serial.printf("[GATEWAY] HTTP Response: %d\n", httpCode);
    http.end();
  }

  sequenceNumber++;
  delay(SEND_INTERVAL_MS);
}
