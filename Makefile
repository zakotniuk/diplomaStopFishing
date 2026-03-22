# Makefile для системы обнаружения фишинга

.PHONY: help install test run train docker-up docker-down clean lint format

# Цвета для вывода
GREEN := \033[0;32m
YELLOW := \033[1;33m
RED := \033[0;31m
NC := \033[0m # No Color

# Переменные
PYTHON := python3
PIP := pip3
DOCKER := docker
DOCKER_COMPOSE := docker-compose
PROJECT_NAME := phishing-detection

help:
	@echo "$(YELLOW)Доступные команды:$(NC)"
	@echo "$(GREEN)install$(NC)     - Установка зависимостей"
	@echo "$(GREEN)dev-install$(NC) - Установка зависимостей для разработки"
	@echo "$(GREEN)test$(NC)        - Запуск тестов"
	@echo "$(GREEN)test-unit$(NC)   - Запуск unit тестов"
	@echo "$(GREEN)test-integration$(NC) - Запуск интеграционных тестов"
	@echo "$(GREEN)run$(NC)         - Запуск приложения локально"
	@echo "$(GREEN)train$(NC)       - Обучение модели"
	@echo "$(GREEN)docker-up$(NC)   - Запуск в Docker"
	@echo "$(GREEN)docker-down$(NC) - Остановка Docker"
	@echo "$(GREEN)clean$(NC)       - Очистка временных файлов"
	@echo "$(GREEN)lint$(NC)        - Проверка кода линтерами"
	@echo "$(GREEN)format$(NC)      - Форматирование кода"
	@echo "$(GREEN)db-init$(NC)     - Инициализация базы данных"
	@echo "$(GREEN)monitor$(NC)     - Запуск мониторинга"

install:
	@echo "$(YELLOW)Установка зависимостей...$(NC)"
	$(PIP) install -r requirements.txt
	@echo "$(GREEN)Зависимости установлены!$(NC)"

dev-install:
	@echo "$(YELLOW)Установка зависимостей для разработки...$(NC)"
	$(PIP) install -r requirements.txt
	$(PIP) install black flake8 mypy pre-commit
	pre-commit install
	@echo "$(GREEN)Зависимости для разработки установлены!$(NC)"

test:
	@echo "$(YELLOW)Запуск всех тестов...$(NC)"
	$(PYTHON) -m pytest tests/ -v --cov=src --cov-report=term-missing

unit-test:
	@echo "$(YELLOW)Запуск unit тестов...$(NC)"
	$(PYTHON) -m pytest tests/unit/ -v

integration-test:
	@echo "$(YELLOW)Запуск интеграционных тестов...$(NC)"
	$(PYTHON) -m pytest tests/integration/ -v

run:
	@echo "$(YELLOW)Запуск приложения...$(NC)"
	$(PYTHON) src/api/app.py

train:
	@echo "$(YELLOW)Обучение модели...$(NC)"
	mkdir -p models
	$(PYTHON) scripts/training/train_model.py \
		--data ./data/phishing_dataset.csv \
		--model-output ./models/random_forest_model.joblib \
		--scaler-output ./models/feature_scaler.joblib \
		--output-dir ./reports

# Docker команды
docker-up:
	@echo "$(YELLOW)Запуск Docker контейнеров...$(NC)"
	$(DOCKER_COMPOSE) up --build -d
	@echo "$(GREEN)Контейнеры запущены!$(NC)"
	@echo "Приложение доступно по адресу: http://localhost:5000"
	@echo "Админ-панель: http://localhost:8080"
	@echo "Grafana: http://localhost:3000 (admin/admin)"
	@echo "Prometheus: http://localhost:9091"

docker-down:
	@echo "$(YELLOW)Остановка Docker контейнеров...$(NC)"
	$(DOCKER_COMPOSE) down
	@echo "$(GREEN)Контейнеры остановлены!$(NC)"

docker-logs:
	@echo "$(YELLOW)Просмотр логов...$(NC)"
	$(DOCKER_COMPOSE) logs -f app

docker-restart:
	@echo "$(YELLOW)Перезапуск контейнеров...$(NC)"
	$(DOCKER_COMPOSE) restart

# Очистка
clean:
	@echo "$(YELLOW)Очистка временных файлов...$(NC)"
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete
	find . -type f -name "*.pyd" -delete
	find . -type f -name ".coverage" -delete
	find . -type d -name ".pytest_cache" -exec rm -rf {} +
	find . -type d -name ".mypy_cache" -exec rm -rf {} +
	find . -type d -name "*.egg-info" -exec rm -rf {} +
	find . -type d -name "dist" -exec rm -rf {} +
	find . -type d -name "build" -exec rm -rf {} +
	@echo "$(GREEN)Очистка завершена!$(NC)"

# Линтинг и форматирование
lint:
	@echo "$(YELLOW)Проверка кода линтерами...$(NC)"
	flake8 src/ tests/ scripts/
	mypy src/ --ignore-missing-imports
	@echo "$(GREEN)Проверка завершена!$(NC)"

format:
	@echo "$(YELLOW)Форматирование кода...$(NC)"
	black src/ tests/ scripts/
	@echo "$(GREEN)Форматирование завершено!$(NC)"

# База данных
db-init:
	@echo "$(YELLOW)Инициализация базы данных...$(NC)"
	@if [ ! -f .env ]; then \
		echo "$(RED)Файл .env не найден. Создайте его из .env.example$(NC)"; \
		exit 1; \
	fi
	$(PYTHON) scripts/database/init_db.py

# Мониторинг
monitor:
	@echo "$(YELLOW)Запуск мониторинга...$(NC)"
	@if [ ! -d "monitoring" ]; then \
		mkdir -p monitoring; \
		echo "Создана директория monitoring"; \
	fi
	@echo "Мониторинг запущен. Используйте Ctrl+C для остановки."
	@echo "Метрики доступны по адресу: http://localhost:5000/api/v1/metrics"

# Деплоймент
deploy-staging:
	@echo "$(YELLOW)Деплой на staging...$(NC)"
	$(DOCKER) build -t $(PROJECT_NAME):staging -f deployments/docker/Dockerfile .
	@echo "$(GREEN)Образ собран!$(NC)"

# Генерация документации
docs:
	@echo "$(YELLOW)Генерация документации API...$(NC)"
	$(PYTHON) scripts/generate_docs.py
	@echo "$(GREEN)Документация сгенерирована!$(NC)"

# Безопасность
security-check:
	@echo "$(YELLOW)Проверка безопасности...$(NC)"
	trivy image $(PROJECT_NAME):latest
	@echo "$(GREEN)Проверка завершена!$(NC)"

# Резервное копирование
backup:
	@echo "$(YELLOW)Создание резервной копии...$(NC)"
	tar -czf backup_$(shell date +%Y%m%d_%H%M%S).tar.gz \
		--exclude=__pycache__ \
		--exclude=*.pyc \
		--exclude=.git \
		--exclude=node_modules \
		--exclude=.venv \
		.
	@echo "$(GREEN)Резервная копия создана!$(NC)"