# Phishing Detection ML System

Система обнаружения фишинговых атак в реальном времени для корпоративной инфраструктуры.

## Основные возможности
- Анализ URL, email и API запросов
- Классификация с вероятностью и объяснениями (SHAP/LIME)
- Интеграция с внешними источниками (PhishTank, Safe Browsing API)
- REST API с latency <100 мс
- Админ-панель для мониторинга

## Технические требования
- Python 3.9+
- PostgreSQL 13+
- Docker 20.10+

## Установка и запуск

### Локальная разработка
```bash
# Клонирование репозитория
git clone <repository-url>
cd phishing-detection

# Установка зависимостей
pip install -r requirements.txt

# Настройка окружения
cp .env.example .env
# Отредактируйте .env файл

# Запуск базы данных
docker-compose up -d postgres

# Запуск приложения
python src/api/app.py
```

### Docker
```bash
docker-compose up --build
```

## Структура проекта
```
├── src/                    # Исходный код
│   ├── api/               # REST API (Flask/FastAPI)
│   ├── models/            # ML модели и обучение
│   ├── features/          # Извлечение признаков
│   ├── data/              # Обработка данных
│   ├── utils/             # Вспомогательные функции
│   ├── monitoring/        # Мониторинг и логирование
│   └── dashboard/         # Админ-панель
├── tests/                 # Тесты
├── configs/               # Конфигурации
├── deployments/           # Деплоймент
├── docs/                  # Документация
└── scripts/               # Скрипты
```

## API Endpoints
- `POST /api/v1/scan/url` - Сканирование URL
- `POST /api/v1/scan/email` - Сканирование email
- `GET /api/v1/health` - Проверка здоровья системы
- `GET /api/v1/metrics` - Метрики ML моделей

## Лицензия
MIT