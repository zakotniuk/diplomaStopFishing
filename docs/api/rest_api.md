# REST API Документация

## Общая информация

### Базовый URL
```
https://api.phishing-detection.com/v1
или
http://localhost:5000/api/v1 (для разработки)
```

### Формат данных
Все запросы и ответы используют JSON формат.

### Аутентификация
Для production среды требуется API ключ:
```
Authorization: Bearer <your_api_key>
```

### Коды ответов
- `200` - Успех
- `400` - Неверный запрос
- `401` - Не авторизован
- `403` - Доступ запрещен
- `404` - Ресурс не найден
- `429` - Слишком много запросов
- `500` - Внутренняя ошибка сервера

### Rate Limiting
- `100 запросов/минуту` на endpoint сканирования
- `1000 запросов/минуту` общий лимит

## Endpoints

### 1. Проверка здоровья системы

**GET** `/health`

Проверяет доступность системы и состояние ML модели.

#### Пример запроса:
```bash
curl -X GET "http://localhost:5000/api/v1/health"
```

#### Пример ответа:
```json
{
  "status": "healthy",
  "timestamp": 1678901234.567,
  "model": {
    "loaded": true,
    "model_type": "RandomForestClassifier",
    "feature_count": 25,
    "explainer_available": true,
    "version": "1.0.0"
  },
  "version": "1.0.0",
  "environment": "production"
}
```

#### Поля ответа:
| Поле | Тип | Описание |
|------|-----|----------|
| status | string | Статус системы (healthy/unhealthy) |
| timestamp | float | Временная метка Unix |
| model.loaded | boolean | Загружена ли модель |
| model.model_type | string | Тип ML модели |
| model.feature_count | integer | Количество признаков |
| model.version | string | Версия модели |
| version | string | Версия API |
| environment | string | Окружение (development/production) |

---

### 2. Сканирование URL

**POST** `/scan/url`

Сканирует URL на признаки фишинга.

#### Пример запроса:
```bash
curl -X POST "http://localhost:5000/api/v1/scan/url" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

#### Пример ответа:
```json
{
  "url": "https://example.com",
  "is_phishing": false,
  "probability": 0.12,
  "confidence": 0.76,
  "features_used": 25,
  "explanations": [
    {
      "feature": "has_https",
      "value": 1.0,
      "shap_value": -0.15,
      "impact": "decreases risk",
      "description": "Наличие HTTPS"
    },
    {
      "feature": "domain_age_days",
      "value": 3650,
      "shap_value": -0.12,
      "impact": "decreases risk",
      "description": "Возраст домена в днях"
    }
  ],
  "timestamp": 1678901234.567,
  "model_version": "1.0.0"
}
```

#### Поля запроса:
| Поле | Тип | Обязательный | Описание | Валидация |
|------|-----|--------------|----------|-----------|
| url | string | Да | URL для сканирования | Макс. 2048 символов, валидный URL |

#### Поля ответа:
| Поле | Тип | Описание |
|------|-----|----------|
| url | string | Исходный URL |
| is_phishing | boolean | Результат классификации |
| probability | float | Вероятность фишинга (0-1) |
| confidence | float | Уверенность предсказания (0-1) |
| features_used | integer | Количество использованных признаков |
| explanations | array | Объяснения предсказания (SHAP) |
| timestamp | float | Временная метка Unix |
| model_version | string | Версия модели |

#### Объяснения (explanations):
Каждый элемент массива содержит:
| Поле | Тип | Описание |
|------|-----|----------|
| feature | string | Название признака |
| value | float | Значение признака |
| shap_value | float | Влияние признака на результат |
| impact | string | Направление влияния |
| description | string | Описание признака |

---

### 3. Сканирование Email

**POST** `/scan/email`

Сканирует email на признаки фишинга.

#### Пример запроса:
```bash
curl -X POST "http://localhost:5000/api/v1/scan/email" \
  -H "Content-Type: application/json" \
  -d '{
    "email_content": "Dear user, please verify your account...",
    "subject": "Important: Verify your account",
    "sender": "security@example.com"
  }'
```

#### Пример ответа:
```json
{
  "is_phishing": true,
  "probability": 0.87,
  "confidence": 0.74,
  "sender": "security@example.com",
  "subject": "Important: Verify your account",
  "explanations": [
    {
      "feature": "suspicious_keywords",
      "value": 3,
      "risk_level": "high",
      "description": "Подозрительные ключевые слова в тексте"
    }
  ],
  "timestamp": 1678901234.567
}
```

#### Поля запроса:
| Поле | Тип | Обязательный | Описание |
|------|-----|--------------|----------|
| email_content | string | Да | Текст email |
| subject | string | Нет | Тема письма |
| sender | string | Нет | Отправитель |

---

### 4. Получение метрик

**GET** `/metrics`

Возвращает метрики в формате Prometheus.

#### Пример запроса:
```bash
curl -X GET "http://localhost:5000/api/v1/metrics"
```

#### Пример ответа:
```
# HELP http_requests_total Total HTTP Requests
# TYPE http_requests_total counter
http_requests_total{method="POST",endpoint="scan_url",status="200"} 150

# HELP phishing_predictions_total Total phishing predictions
# TYPE phishing_predictions_total counter
phishing_predictions_total{result="phishing"} 45
phishing_predictions_total{result="legitimate"} 105
```

---

### 5. Статистика системы

**GET** `/stats`

Возвращает статистику работы системы.

#### Пример запроса:
```bash
curl -X GET "http://localhost:5000/api/v1/stats"
```

#### Пример ответа:
```json
{
  "total_predictions": {
    "phishing": 45,
    "legitimate": 105
  },
  "requests_per_minute": 100,
  "model_info": {
    "version": "1.0.0",
    "type": "RandomForestClassifier",
    "features": 25,
    "n_estimators": 100,
    "last_loaded": "2024-01-15T10:30:00Z"
  },
  "uptime": 86400.5,
  "average_latency_ms": 45.2
}
```

---

## Ошибки

### Формат ошибки:
```json
{
  "error": "Описание ошибки",
  "code": "ERROR_CODE",
  "details": {
    "field": "Дополнительная информация"
  },
  "timestamp": 1678901234.567
}
```

### Коды ошибок:
| Код | HTTP Status | Описание |
|-----|-------------|----------|
| INVALID_URL | 400 | Неверный формат URL |
| URL_TOO_LONG | 400 | URL превышает максимальную длину |
| MISSING_REQUIRED_FIELD | 400 | Отсутствует обязательное поле |
| RATE_LIMIT_EXCEEDED | 429 | Превышен лимит запросов |
| MODEL_NOT_LOADED | 500 | ML модель не загружена |
| EXTERNAL_API_ERROR | 502 | Ошибка внешнего API |
| INTERNAL_ERROR | 500 | Внутренняя ошибка сервера |

---

## Примеры использования

### Python:
```python
import requests
import json

API_URL = "http://localhost:5000/api/v1"

# Сканирование URL
def scan_url(url):
    response = requests.post(
        f"{API_URL}/scan/url",
        json={"url": url},
        timeout=10
    )
    
    if response.status_code == 200:
        return response.json()
    else:
        raise Exception(f"API error: {response.text}")

# Проверка здоровья
def check_health():
    response = requests.get(f"{API_URL}/health", timeout=5)
    return response.json()

# Пример использования
if __name__ == "__main__":
    # Проверяем здоровье системы
    health = check_health()
    print(f"System status: {health['status']}")
    
    # Сканируем URL
    result = scan_url("https://example.com")
    print(f"URL: {result['url']}")
    print(f"Is phishing: {result['is_phishing']}")
    print(f"Probability: {result['probability']:.3f}")
```

### JavaScript:
```javascript
const API_URL = 'http://localhost:5000/api/v1';

async function scanUrl(url) {
    const response = await fetch(`${API_URL}/scan/url`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify({ url })
    });
    
    if (!response.ok) {
        throw new Error(`API error: ${response.status}`);
    }
    
    return await response.json();
}

// Пример использования
scanUrl('https://example.com')
    .then(result => {
        console.log(`URL: ${result.url}`);
        console.log(`Is phishing: ${result.is_phishing}`);
        console.log(`Probability: ${result.probability}`);
    })
    .catch(error => {
        console.error('Error:', error);
    });
```

### cURL для тестирования:
```bash
# Тест здоровья
curl -X GET "http://localhost:5000/api/v1/health"

# Тест сканирования легитимного URL
curl -X POST "http://localhost:5000/api/v1/scan/url" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://google.com"}'

# Тест сканирования подозрительного URL
curl -X POST "http://localhost:5000/api/v1/scan/url" \
  -H "Content-Type: application/json" \
  -d '{"url": "http://secure-verify-paypal.tk/login"}'

# Тест rate limiting
for i in {1..15}; do
  curl -X POST "http://localhost:5000/api/v1/scan/url" \
    -H "Content-Type: application/json" \
    -d '{"url": "https://test'$i'.com"}'
  echo
  sleep 0.1
done
```

---

## Производительность

### Ожидаемые показатели:
- **Latency**: < 100ms (95 перцентиль)
- **Throughput**: 1000+ запросов/секунду
- **Availability**: 99.9%
- **Accuracy**: 97%+

### Мониторинг:
- **Endpoint**: `/metrics` (Prometheus format)
- **Dashboard**: Grafana (http://localhost:3000)
- **Alerts**: Slack/Email при degradation

---

## Версионирование

API использует semantic versioning в URL:
- `/api/v1/` - текущая версия
- `/api/v2/` - следующая мажорная версия

Изменения в мажорной версии могут содержать breaking changes.

---

## Поддержка

### Контакты:
- **Email**: api-support@phishing-detection.com
- **Slack**: #api-support
- **Документация**: https://docs.phishing-detection.com

### SLA:
- **Response Time**: < 24 часа для критических issues
- **Uptime**: 99.9% гарантируется
- **Support Hours**: 24/7 для enterprise клиентов

---

*Последнее обновление: $(date)*
*Версия API: 1.0.0*