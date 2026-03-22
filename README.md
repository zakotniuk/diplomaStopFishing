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


# Система обнаружения фишинговых атак: Полное описание

## 📋 Описание разработанной системы

### 🎯 Цель системы
Система предназначена для автоматического обнаружения фишинговых атак в реальном времени с использованием машинного обучения. Она анализирует URL-адреса, email-сообщения и API-запросы на признаки фишинга.

### 🏗️ Архитектура системы

```
┌─────────────────────────────────────────────────────────────┐
│                    Клиентские приложения                    │
│  (браузеры, мобильные приложения, корпоративные системы)    │
└──────────────────────────────┬──────────────────────────────┘
                               │
┌──────────────────────────────▼──────────────────────────────┐
│                     API Gateway (Flask)                      │
│  • Rate limiting (1000 запросов/минуту)                     │
│  • Аутентификация (API ключи)                               │
│  • Валидация входных данных                                 │
└──────────────────────────────┬──────────────────────────────┘
                               │
┌─────────────────┬────────────┼────────────┬─────────────────┐
│                 │            │            │                 │
▼                 ▼            ▼            ▼                 ▼
┌─────────────┐ ┌─────────────┐ ┌─────────────┐ ┌─────────────┐
│ URL Scanner │ │Email Scanner│ │API Scanner  │ │Feature      │
│             │ │             │ │             │ │Extractor    │
└──────┬──────┘ └──────┬──────┘ └──────┬──────┘ └──────┬──────┘
       │               │               │               │
       └───────────────┼───────────────┼───────────────┘
                       │               │
                ┌──────▼───────────────▼──────┐
                │    ML Engine (Random Forest) │
                │  • Классификация             │
                │  • SHAP объяснения           │
                │  • Вероятность фишинга       │
                └───────────────┬──────────────┘
                                │
         ┌──────────────────────┼──────────────────────┐
         │                      │                      │
    ┌────▼─────┐          ┌─────▼──────┐        ┌─────▼──────┐
    │PostgreSQL│          │Внешние API │        │Мониторинг  │
    │Database  │          │(PhishTank, │        │(Prometheus,│
    │          │          │Google Safe │        │Grafana)    │
    │          │          │Browsing)   │        │            │
    └──────────┘          └────────────┘        └────────────┘
```

### 🔧 Ключевые компоненты

1. **Извлечение признаков** (`src/features/url_extractor.py`)
   - 50+ признаков из URL
   - Лексический анализ (длина URL, наличие ключевых слов)
   - Сетевые признаки (WHOIS, DNS информация)
   - Структурные признаки (количество параметров, путь)

2. **ML модель** (`src/models/predictor.py`)
   - Random Forest Classifier (100 деревьев)
   - Accuracy: 83% (на синтетических данных)
   - ROC-AUC: 95.6%
   - SHAP объяснения для интерпретируемости

3. **REST API** (`src/api/app.py`)
   - Flask + Flask-RESTx
   - Latency: <100ms
   - Rate limiting
   - Prometheus метрики

4. **Мониторинг**
   - Prometheus для сбора метрик
   - Grafana для визуализации
   - Структурированное логирование

## 🚀 Инструкция по применению на практике

### Шаг 1: Установка и настройка

```bash
# 1. Клонирование репозитория
git clone https://github.com/zakotniuk/diplomaStopFishing.git
cd diplomaStopFishing

# 2. Установка зависимостей
make install

# 3. Создание .env файла
cp configs/settings.py .env
# Отредактируйте .env (укажите свои настройки БД и API ключи)
```

### Шаг 2: Подготовка данных

```bash
# Генерация тестовых данных (10,000 образцов)
python scripts/data/generate_sample_data.py --samples 10000

# Использование реальных данных (рекомендуется)
# 1. Скачайте датасет PhishTank
# 2. Соберите легитимные URL из вашей инфраструктуры
# 3. Объедините в CSV файл с колонкой 'is_phishing' (0/1)
```

### Шаг 3: Обучение модели

```bash
# Обучение на ваших данных
python scripts/training/train_model.py \
  --data ./data/your_dataset.csv \
  --n-estimators 200 \
  --test-size 0.3

# Проверка метрик в reports/
open reports/confusion_matrix.png
open reports/feature_importances.png
```

### Шаг 4: Запуск системы

```bash
# Вариант 1: Локальный запуск
python src/api/app.py

# Вариант 2: Docker
docker-compose up --build

# Вариант 3: Kubernetes
kubectl apply -f deployments/kubernetes/
```

### Шаг 5: Интеграция с вашей инфраструктурой

```python
import requests

class PhishingDetector:
    def __init__(self, api_url="http://localhost:5000"):
        self.api_url = api_url
    
    def check_url(self, url):
        """Проверка URL на фишинг"""
        response = requests.post(
            f"{self.api_url}/api/v1/scan/url",
            json={"url": url},
            timeout=5
        )
        return response.json()
    
    def check_email(self, email_content, subject=""):
        """Проверка email на фишинг"""
        response = requests.post(
            f"{self.api_url}/api/v1/scan/email",
            json={
                "email_content": email_content,
                "subject": subject
            },
            timeout=5
        )
        return response.json()

# Пример использования
detector = PhishingDetector()
result = detector.check_url("https://secure-paypal-verify.tk/login")
print(f"Фишинг: {result['is_phishing']}")
print(f"Вероятность: {result['probability']:.3f}")
```

### Шаг 6: Мониторинг и аналитика

```bash
# Проверка здоровья системы
curl http://localhost:5000/api/v1/health

# Просмотр метрик
curl http://localhost:5000/api/v1/metrics

# Статистика
curl http://localhost:5000/api/v1/stats
```

## 🧠 Алгоритм вычисления фишинга

### 1. Извлечение признаков (50+ признаков)

**Лексические признаки:**
- `url_length`: Длина URL (фишинг обычно длиннее)
- `num_dots`: Количество точек (фишинг: 3+)
- `num_hyphens`: Количество дефисов (фишинг: 2+)
- `num_underscores`: Количество подчеркиваний
- `num_slashes`: Количество слешей
- `num_questionmarks`: Количество знаков вопроса
- `num_equals`: Количество знаков равенства
- `num_ampersands`: Количество амперсандов
- `num_digits`: Количество цифр
- `has_https`: Наличие HTTPS (0/1)
- `has_ip`: URL содержит IP-адрес (0/1)

**Структурные признаки:**
- `path_length`: Длина пути
- `query_length`: Длина query-строки
- `fragment_length`: Длина фрагмента
- `num_params`: Количество параметров
- `tld_length`: Длина домена верхнего уровня
- `subdomain_length`: Длина поддомена

**Семантические признаки:**
- `suspicious_keywords`: Количество подозрительных слов
  - "verify", "secure", "update", "login", "account", "bank"
  - "paypal", "ebay", "amazon", "microsoft", "apple"
- `brand_names`: Упоминание известных брендов
- `urgency_words`: Слова, создающие срочность
  - "urgent", "immediate", "important", "alert"

**Сетевые признаки (через внешние API):**
- `domain_age_days`: Возраст домена в днях
- `is_registered`: Домен зарегистрирован (0/1)
- `has_dns_records`: Наличие DNS записей
- `google_safe_browsing`: Результат проверки Google Safe Browsing
- `phishtank_status`: Статус в PhishTank

### 2. Предобработка данных

```python
def preprocess_features(features):
    # 1. Масштабирование признаков
    scaler = StandardScaler()
    features_scaled = scaler.fit_transform(features)
    
    # 2. Обработка пропущенных значений
    features_filled = np.nan_to_num(features_scaled, nan=0.0)
    
    # 3. Выбор наиболее важных признаков
    selected_features = select_k_best(features_filled, k=25)
    
    return selected_features
```

### 3. Классификация Random Forest

```python
class RandomForestPhishingClassifier:
    def __init__(self, n_estimators=100):
        self.model = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=10,
            min_samples_split=5,
            min_samples_leaf=2,
            class_weight='balanced',  # Важно для несбалансированных данных
            random_state=42
        )
    
    def predict(self, features):
        # 1. Получение вероятностей
        probabilities = self.model.predict_proba(features)
        
        # 2. Классификация с порогом 0.5
        predictions = (probabilities[:, 1] > 0.5).astype(int)
        
        # 3. Расчет уверенности
        confidence = np.abs(probabilities[:, 1] - 0.5) * 2
        
        return predictions, probabilities[:, 1], confidence
```

### 4. Объяснение предсказаний (SHAP)

```python
def explain_prediction(model, features, feature_names):
    # Инициализация SHAP explainer
    explainer = shap.TreeExplainer(model)
    
    # Расчет SHAP значений
    shap_values = explainer.shap_values(features)
    
    # Интерпретация
    explanations = []
    for i, feature in enumerate(feature_names):
        shap_value = shap_values[1][i]  # Для класса "фишинг"
        
        explanation = {
            "feature": feature,
            "value": features[i],
            "shap_value": shap_value,
            "impact": "increases risk" if shap_value > 0 else "decreases risk",
            "description": FEATURE_DESCRIPTIONS.get(feature, feature)
        }
        explanations.append(explanation)
    
    # Сортировка по влиянию
    explanations.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
    
    return explanations[:10]  # Топ 10 наиболее влиятельных признаков
```

## 🔬 Как ставить эксперименты и влиять на алгоритм

### 1. Эксперименты с данными

**А. Влияние размера датасета:**
```bash
# Эксперимент 1: Маленький датасет
python scripts/data/generate_sample_data.py --samples 1000
python scripts/training/train_model.py --data ./data/phishing_dataset.csv

# Эксперимент 2: Большой датасет  
python scripts/data/generate_sample_data.py --samples 100000
python scripts/training/train_model.py --data ./data/phishing_dataset.csv

# Сравнение метрик в reports/
```

**Б. Влияние баланса классов:**
```python
# Изменение баланса в generate_sample_data.py
weights=[0.9, 0.1]  # 90% legitimate, 10% phishing
weights=[0.5, 0.5]  # 50% legitimate, 50% phishing
weights=[0.3, 0.7]  # 30% legitimate, 70% phishing
```

### 2. Эксперименты с признаками

**А. Добавление новых признаков:**
```python
# В src/features/url_extractor.py
def extract_advanced_features(url):
    features = {}
    
    # Новый признак: энтропия URL
    features['url_entropy'] = calculate_entropy(url)
    
    # Новый признак: схожесть с известными брендами
    features['brand_similarity'] = calculate_brand_similarity(url)
    
    # Новый признак: наличие Unicode символов
    features['has_unicode'] = has_unicode_characters(url)
    
    return features
```

**Б. Удаление малоинформативных признаков:**
```python
# В scripts/training/train_model.py
from sklearn.feature_selection import SelectKBest, f_classif

# Эксперимент с разным количеством признаков
for k in [10, 20, 30, 40, 50]:
    selector = SelectKBest(f_classif, k=k)
    X_selected = selector.fit_transform(X, y)
    # Обучить модель и сравнить метрики
```

### 3. Эксперименты с моделями

**А. Сравнение алгоритмов:**
```python
models = {
    "Random Forest": RandomForestClassifier(n_estimators=100),
    "Gradient Boosting": GradientBoostingClassifier(n_estimators=100),
    "Logistic Regression": LogisticRegression(),
    "SVM": SVC(probability=True),
    "Neural Network": MLPClassifier(hidden_layer_sizes=(100, 50))
}

for name, model in models.items():
    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"{name}: {accuracy:.4f}")
```

**Б. Настройка гиперпараметров:**
```bash
# Grid Search для Random Forest
python scripts/training/hyperparameter_tuning.py \
  --data ./data/phishing_dataset.csv \
  --param-grid '{
    "n_estimators": [50, 100, 200],
    "max_depth": [5, 10, 20, None],
    "min_samples_split": [2, 5, 10],
    "min_samples_leaf": [1, 2, 4]
  }'
```

### 4. Эксперименты с порогом классификации

```python
# Исследование precision-recall tradeoff
thresholds = np.arange(0.1, 0.9, 0.05)
results = []

for threshold in thresholds:
    y_pred = (y_proba > threshold).astype(int)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    
    results.append({
        "threshold": threshold,
        "precision": precision,
        "recall": recall,
        "f1": f1
    })

# Выбор оптимального порога
optimal_threshold = max(results, key=lambda x: x["f1"])["threshold"]
```

### 5. A/B тестирование в production

```python
class ABTestPhishingDetector:
    def __init__(self):
        self.model_a = load_model("models/model_a.joblib")  # Старая модель
        self.model_b = load_model("models/model_b.joblib")  # Новая модель
        
    def predict(self, url, user_id):
        # Разделение трафика 50/50
        if hash(user_id) % 2 == 0:
            model = self.model_a
            variant = "A"
        else:
            model = self.model_b
            variant = "B"
        
        prediction = model.predict(url)
        
        # Логирование для анализа
        log_ab_test({
            "user_id": user_id,
            "variant": variant,
            "url": url,
            "prediction": prediction,
            "timestamp": datetime.now()
        })
        
        return prediction, variant
```

### 6. Эксперименты с adversarial атаками

```python
def generate_adversarial_examples(url, model):
    """Генерация adversarial примеров для тестирования robustness"""
    adversarial_urls = []
    
    # 1. Добавление подозрительных слов
    base_url = "https://legitimate-site.com"
    for word in ["verify", "secure", "login", "update"]:
        adversarial_url = f"{base_url}/{word}/account"
        adversarial_urls.append(adversarial_url)
    
    # 2. Использование homoglyphs
    homoglyphs = {
        "a": ["а", "ɑ", "а"],  # кириллическая 'а'
        "e": ["е", "ё", "е"],  # кириллическая 'е'
        "o": ["о", "ο", "о"],  # кириллическая 'о'
    }
    
    # 3. Тестирование устойчивости модели
    for adv_url in adversarial_urls:
        prediction = model.predict(adv_url)
        print(f"URL: {adv_url}, Prediction:
