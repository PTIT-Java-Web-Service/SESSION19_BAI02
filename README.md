# BT02: Access Token bị lộ - Hậu quả và cách phòng tránh

## Phần 1 - Phân tích logic

### Lỗ hổng 1: HARDCODED_SECRET_KEY

Khóa bí mật bị hardcode trực tiếp trong mã nguồn:
```java
private static final String HARDCODED_SECRET_KEY = "ThisIsAVerySecretKeyButItsHardcodedAndTooShort";
```

**Hậu quả:**
- Reverse engineering: Kẻ tấn công có thể decompile file .class để lấy key.
- Lộ kho mã nguồn: Nếu repository bị truy cập trái phép, key bị lộ hoàn toàn.
- Khi có secret key, kẻ tấn công tạo token giả mạo với quyền admin, toàn quyền truy cập hệ thống.

### Lỗ hổng 2: ACCESS_TOKEN_EXPIRATION_DAYS = 30

Thời gian sống Access Token quá dài (30 ngày):
```java
private static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30;
```

**Hậu quả:**
- Token bị đánh cắp sẽ có hiệu lực trong 30 ngày.
- Kẻ tấn công có thể thực hiện giao dịch trái phép trong thời gian dài.
- Không có cơ hội phát hiện và vô hiệu hóa kịp thời.

### Kịch bản tấn công tổng hợp
1. Kẻ tấn công lấy được secret key (từ repository hoặc decompile).
2. Tạo token giả mạo `subject=admin`.
3. Token có hiệu lực 30 ngày, đủ thời gian đánh cắp toàn bộ dữ liệu chứng khoán.
4. Hệ thống không phát hiện được vì token có chữ ký hợp lệ.

## Phần 2 - Thực thi

### Khắc phục lỗ hổng 1
Secret key được lấy từ biến môi trường:
```java
String envKey = System.getenv("JWT_SECRET_KEY");
```
Yêu cầu key tối thiểu 32 ký tự (256 bit) để chống brute-force.

### Khắc phục lỗ hổng 2
```java
private static final long ACCESS_TOKEN_EXPIRATION_MINUTES = 15;
```
Giảm thời gian sống xuống 15 phút, giảm thiểu rủi ro khi token bị lộ.

### Kết quả main method
- Token hợp lệ được tạo và xác thực thành công.
- Token giả mạo với key sai bị từ chối (REJECTED).
- Token có thời hạn 15 phút.
