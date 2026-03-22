# Архитектура системы обнаружения фишинга

## Обзор системы

Система обнаружения фишинга представляет собой микросервисную архитектуру, состоящую из следующих основных компонентов:

```mermaid
graph TB
    A[Клиент] --> B[API Gateway]
    B --> C[Сервис сканирования URL]
    B --> D[Сервис сканирования Email]
    B --> E[Сервис сканирования API]
    C --> F[ML Модель]
    D --> F
    E --> F
    F --> G[База данных]
    F --> H[Внешние API]
    I[Мониторинг] --> C
    I --> D
    I --> E
    J[Админ-панель] --> G
```

## Компоненты системы

### 1. API Gateway
- **Назначение**: Единая точка входа для всех запросов
- **Технологии**: Flask/FastAPI с CORS и rate limiting
- **Endpoints**:
  - `/api/v1/scan/url` - сканирование URL
  - `/api/v1/scan/email` - сканирование email
  - `/api/v1/health` - проверка здоровья
  - `/api/v1/metrics` - метрики Prometheus

### 2. Сервис извлечения признаков
- **Назначение**: Извлечение признаков из различных источников
- **Модули**:
  - `URLFeatureExtractor`: 50+ признаков из URL
  - `EmailFeatureExtractor`: признаки из email
  - `APIFeatureExtractor`: признаки из API запросов

### 3. ML Engine
- **Назначение**: Классификация и объяснение предсказаний
- **Модели**:
  - Random Forest (основная)
  - Gradient Boosting (резервная)
  - Neural Network (экспериментальная)
- **Объяснимость**: SHAP/LIME для интерпретации

### 4. База данных
- **Назначение**: Хранение результатов, логов и метрик
- **Технологии**: PostgreSQL + Redis (кэш)
- **Таблицы**:
  - `scan_results` - результаты сканирования
  - `user_feedback` - фидбэк пользователей
  - `model_versions` - версии моделей
  - `system_logs` - системные логи

### 5. Внешние интеграции
- **PhishTank**: Актуальная база фишинговых URL
- **Google Safe Browsing**: Проверка через API
- **VirusTotal**: Сканирование файлов
- **WHOIS/DNS**: Информация о доменах

### 6. Мониторинг и логирование
- **Prometheus**: Сбор метрик
- **Grafana**: Визуализация
- **ELK Stack**: Централизованное логирование
- **AlertManager**: Оповещения

## Поток данных

### Сценарий сканирования URL:

```mermaid
sequenceDiagram
    participant C as Клиент
    participant A as API Gateway
    participant F as Feature Extractor
    participant M as ML Model
    participant D as База данных
    participant E as Внешние API
    
    C->>A: POST /scan/url
    A->>F: Извлечение признаков
    F->>E: Запрос WHOIS/DNS
    E-->>F: Данные о домене
    F->>M: Вектор признаков
    M->>M: Классификация + SHAP
    M->>D: Сохранение результата
    D-->>M: Подтверждение
    M-->>A: Результат + объяснения
    A-->>C: JSON ответ
```

## Требования к инфраструктуре

### Минимальные требования:
- **CPU**: 4 ядра
- **RAM**: 8 GB
- **Storage**: 50 GB SSD
- **Network**: 100 Mbps

### Рекомендуемые требования:
- **CPU**: 8 ядер
- **RAM**: 16 GB
- **Storage**: 200 GB SSD
- **Network**: 1 Gbps

## Масштабируемость

### Горизонтальное масштабирование:
1. **Stateless API**: Легко масштабируется
2. **Load Balancer**: Распределение нагрузки
3. **Database Replication**: Master-slave
4. **Cache Layer**: Redis кластер

### Вертикальное масштабирование:
1. **ML Model**: Более мощные GPU
2. **Database**: Больше RAM/CPU
3. **Storage**: Быстрые NVMe диски

## Безопасность

### Защита API:
1. **Rate Limiting**: Ограничение запросов
2. **API Keys**: Аутентификация
3. **CORS**: Контроль доступа
4. **Input Validation**: Валидация входных данных

### Защита данных:
1. **Encryption**: TLS 1.3
2. **Data Masking**: Маскирование чувствительных данных
3. **Audit Logs**: Логирование доступа
4. **GDPR Compliance**: Соответствие регуляциям

## Резервное копирование и восстановление

### Стратегия бэкапов:
1. **Ежедневно**: Полный бэкап
2. **Каждый час**: Инкрементальный
3. **Реализация**: pg_dump + S3

### Восстановление:
1. **RTO**: < 1 часа
2. **RPO**: < 15 минут
3. **Процедура**: Автоматическое восстановление

## Мониторинг и алертинг

### Ключевые метрики:
1. **Latency**: < 100ms
2. **Throughput**: > 1000 req/s
3. **Error Rate**: < 0.1%
4. **Model Accuracy**: > 97%

### Каналы оповещений:
1. **Email**: Критические ошибки
2. **Slack**: Предупреждения
3. **SMS**: Системные сбои
4. **PagerDuty**: 24/7 дежурство

## Развертывание

### Локальная разработка:
```bash
# Клонирование
git clone <repo>
cd phishing-detection

# Установка
make install
make db-init
make train
make run
```

### Docker:
```bash
docker-compose up --build
```

### Kubernetes:
```bash
kubectl apply -f deployments/kubernetes/
```

### CI/CD:
1. **GitHub Actions**: Тестирование
2. **Docker Hub**: Сборка образов
3. **Helm Charts**: Деплоймент
4. **ArgoCD**: GitOps

## Технический стек

### Backend:
- **Python 3.9+**: Основной язык
- **Flask/FastAPI**: Веб-фреймворк
- **Scikit-learn**: ML библиотека
- **SQLAlchemy**: ORM

### Базы данных:
- **PostgreSQL**: Основная БД
- **Redis**: Кэширование
- **Elasticsearch**: Логи

### Инфраструктура:
- **Docker**: Контейнеризация
- **Kubernetes**: Оркестрация
- **Terraform**: Infrastructure as Code
- **Ansible**: Конфигурация

### Мониторинг:
- **Prometheus**: Метрики
- **Grafana**: Дашборды
- **Loki**: Логи
- **AlertManager**: Оповещения

## Дорожная карта развития

### Фаза 1 (MVP):
- [x] Базовая классификация URL
- [x] REST API
- [x] Локальное развертывание

### Фаза 2 (Production):
- [ ] Email сканирование
- [ ] API сканирование
- [ ] Кластерное развертывание
- [ ] Продвинутый мониторинг

### Фаза 3 (Enterprise):
- [ ] Real-time streaming
- [ ] Автоматическое обучение
- [ ] Мультитенантность
- [ ] Расширенная аналитика

## Контакты и поддержка

### Команда разработки:
- **Lead Developer**: [Имя]
- **ML Engineer**: [Имя]
- **DevOps Engineer**: [Имя]
- **Security Specialist**: [Имя]

### Документация:
- [API Documentation](/docs/api/)
- [Deployment Guide](/docs/deployment/)
- [Troubleshooting](/docs/troubleshooting/)

### Поддержка:
- **Email**: support@phishing-detection.com
- **Slack**: #phishing-detection
- **Issues**: GitHub Issues

---

*Последнее обновление: $(date)*