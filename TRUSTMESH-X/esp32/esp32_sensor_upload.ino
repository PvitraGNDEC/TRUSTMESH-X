/*
 * TRUSTMESH-X ESP32 + DHT11 authenticated telemetry node
 *
 * Upload with Arduino IDE after filling WIFI_SSID, WIFI_PASSWORD,
 * DEVICE_ID, HMAC_SECRET, and optionally GATEWAY_URL.
 *
 * Canonical message used for HMAC-SHA256:
 * device_id|sequence|temperature|humidity|timestamp
 */
#include <WiFi.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <DHT.h>
#include "mbedtls/md.h"

// -------------------- USER CONFIGURATION --------------------
const char* WIFI_SSID = "YOUR_WIFI_SSID";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";

// Use the IP/port of a real TRUSTMESH-X HTTP gateway on the same LAN.
// Leave empty ("") for sensor + Serial Monitor testing only.
const char* GATEWAY_URL = "http://YOUR_GATEWAY_IP:8505/api/telemetry";

// Must match the gateway's provisioned secret exactly. Never publish it.
const char* DEVICE_ID = "ESP32-TEST-01";
const char* HMAC_SECRET = "REPLACE_WITH_THE_DEVICE_SECRET";

#define DHT_PIN 4
#define DHT_TYPE DHT11
const unsigned long SEND_INTERVAL_MS = 5000;
// ------------------------------------------------------------

DHT dht(DHT_PIN, DHT_TYPE);
Preferences preferences;
uint32_t sequenceNumber = 1;

String hmacSha256Hex(const String& message, const char* secret) {
  byte digest[32];
  mbedtls_md_context_t context;
  const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

  mbedtls_md_init(&context);
  if (mbedtls_md_setup(&context, info, 1) != 0 ||
      mbedtls_md_hmac_starts(&context, reinterpret_cast<const unsigned char*>(secret), strlen(secret)) != 0 ||
      mbedtls_md_hmac_update(&context, reinterpret_cast<const unsigned char*>(message.c_str()), message.length()) != 0 ||
      mbedtls_md_hmac_finish(&context, digest) != 0) {
    mbedtls_md_free(&context);
    return "";
  }
  mbedtls_md_free(&context);

  String result;
  result.reserve(64);
  for (int i = 0; i < 32; ++i) {
    if (digest[i] < 16) result += '0';
    result += String(digest[i], HEX);
  }
  result.toLowerCase();
  return result;
}

void connectWiFi() {
  if (WiFi.status() == WL_CONNECTED) return;
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("[TRUSTMESH-X] Connecting to Wi-Fi");
  for (int attempt = 0; attempt < 30 && WiFi.status() != WL_CONNECTED; ++attempt) {
    delay(500);
    Serial.print('.');
  }
  if (WiFi.status() == WL_CONNECTED) {
    Serial.println();
    Serial.print("[TRUSTMESH-X] Wi-Fi connected. ESP32 IP: ");
    Serial.println(WiFi.localIP());
  } else {
    Serial.println("\n[TRUSTMESH-X] Wi-Fi connection failed; retrying next cycle.");
  }
}

void setup() {
  Serial.begin(115200);
  delay(1000);
  dht.begin();

  // Preserve the monotonic sequence counter across resets/reboots.
  preferences.begin("trustmesh", false);
  sequenceNumber = preferences.getUInt("sequence", 1);
  if (sequenceNumber == 0) sequenceNumber = 1;

  connectWiFi();
  Serial.println("[TRUSTMESH-X] Authenticated ESP32 + DHT11 node ready.");
  Serial.print("[TRUSTMESH-X] Device ID: ");
  Serial.println(DEVICE_ID);
  Serial.print("[TRUSTMESH-X] Starting sequence: ");
  Serial.println(sequenceNumber);
}

void loop() {
  connectWiFi();

  float humidity = dht.readHumidity();
  float temperature = dht.readTemperature();
  if (isnan(humidity) || isnan(temperature)) {
    Serial.println("[TRUSTMESH-X] DHT11 read failed.");
    delay(2000);
    return;
  }

  // This timestamp is seconds since this boot. The sequence number is the
  // replay-protection value and persists through reboot using ESP32 NVS.
  uint32_t timestamp = millis() / 1000;
  char canonical[180];
  snprintf(canonical, sizeof(canonical), "%s|%lu|%.2f|%.2f|%lu",
           DEVICE_ID, (unsigned long)sequenceNumber, temperature, humidity,
           (unsigned long)timestamp);

  String signature = hmacSha256Hex(String(canonical), HMAC_SECRET);
  if (signature.length() != 64) {
    Serial.println("[TRUSTMESH-X] HMAC computation failed; packet not sent.");
    delay(SEND_INTERVAL_MS);
    return;
  }

  String payload = "{";
  payload += "\"device_id\":\"" + String(DEVICE_ID) + "\",";
  payload += "\"sequence\":" + String(sequenceNumber) + ",";
  payload += "\"temperature\":" + String(temperature, 2) + ",";
  payload += "\"humidity\":" + String(humidity, 2) + ",";
  payload += "\"timestamp\":" + String(timestamp) + ",";
  payload += "\"hmac\":\"" + signature + "\"}";

  Serial.println("[TRUSTMESH-X] Telemetry: " + payload);

  if (WiFi.status() == WL_CONNECTED && strlen(GATEWAY_URL) > 0 &&
      String(GATEWAY_URL).indexOf("YOUR_GATEWAY_IP") < 0) {
    HTTPClient http;
    http.begin(GATEWAY_URL);
    http.addHeader("Content-Type", "application/json");
    int responseCode = http.POST(payload);
    Serial.printf("[TRUSTMESH-X] Gateway HTTP response: %d\n", responseCode);
    if (responseCode > 0) Serial.println(http.getString());
    http.end();
  } else {
    Serial.println("[TRUSTMESH-X] Serial-only mode: configure GATEWAY_URL for HTTP delivery.");
  }

  ++sequenceNumber;
  preferences.putUInt("sequence", sequenceNumber);
  delay(SEND_INTERVAL_MS);
}
