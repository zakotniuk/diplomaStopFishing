"""Скрипт для обучения модели обнаружения фишинга"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    accuracy_score, f1_score, roc_auc_score,
    confusion_matrix, classification_report
)
import joblib
import argparse
import sys
import os
from datetime import datetime
import matplotlib.pyplot as plt
import seaborn as sns

# Добавляем путь к src для импорта модулей
sys.path.append(os.path.join(os.path.dirname(__file__), '../..'))

from src.utils.logger import setup_logger, model_logger

logger = setup_logger("model_training")


def load_dataset(data_path: str) -> pd.DataFrame:
    """Загрузка датасета"""
    logger.info(f"Loading dataset from {data_path}")
    
    if data_path.endswith('.csv'):
        df = pd.read_csv(data_path)
    elif data_path.endswith('.parquet'):
        df = pd.read_parquet(data_path)
    else:
        raise ValueError(f"Unsupported file format: {data_path}")
    
    logger.info(f"Dataset loaded: {df.shape[0]} rows, {df.shape[1]} columns")
    return df


def prepare_features(df: pd.DataFrame) -> tuple:
    """Подготовка признаков и целевой переменной"""
    # Ищем столбец с целевой переменной
    target_col = 'is_phishing'
    if target_col not in df.columns:
        # Если нет is_phishing, берем последний столбец
        target_col = df.columns[-1]
    
    # Все остальные столбцы - признаки
    feature_cols = [col for col in df.columns if col != target_col]
    
    X = df[feature_cols].values
    y = df[target_col].values
    
    # Проверка баланса классов
    unique, counts = np.unique(y, return_counts=True)
    for cls, count in zip(unique, counts):
        logger.info(f"Class {cls}: {count} samples ({count/len(y)*100:.1f}%)")
    
    return X, y


def train_random_forest(X_train: np.ndarray, y_train: np.ndarray, 
                        n_estimators: int = 100, max_depth: int = None) -> RandomForestClassifier:
    """Обучение модели Random Forest"""
    logger.info(f"Training Random Forest with {n_estimators} estimators")
    
    model = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        random_state=42,
        n_jobs=-1,
        class_weight='balanced'
    )
    
    model.fit(X_train, y_train)
    logger.info("Random Forest training completed")
    
    return model


def evaluate_model(model, X_test: np.ndarray, y_test: np.ndarray, 
                   X_train: np.ndarray = None, y_train: np.ndarray = None) -> dict:
    """Оценка модели"""
    metrics = {}
    
    # Предсказания на тестовой выборке
    y_pred = model.predict(X_test)
    y_pred_proba = model.predict_proba(X_test)[:, 1]
    
    # Базовые метрики
    metrics['accuracy'] = accuracy_score(y_test, y_pred)
    metrics['f1'] = f1_score(y_test, y_pred, average='binary')  # binary для 2 классов
    metrics['roc_auc'] = roc_auc_score(y_test, y_pred_proba)
    
    # Матрица ошибок
    cm = confusion_matrix(y_test, y_pred)
    metrics['confusion_matrix'] = cm
    
    # Отчет классификации
    metrics['classification_report'] = classification_report(y_test, y_pred, output_dict=True)
    
    # Кросс-валидация
    if X_train is not None and y_train is not None:
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        cv_scores = cross_val_score(model, X_train, y_train, cv=cv, scoring='accuracy')
        metrics['cv_accuracy_mean'] = cv_scores.mean()
        metrics['cv_accuracy_std'] = cv_scores.std()
    
    # Важность признаков
    if hasattr(model, 'feature_importances_'):
        metrics['feature_importances'] = model.feature_importances_
    
    return metrics


def save_model(model, scaler, model_path: str, scaler_path: str, metrics: dict):
    """Сохранение модели и метрик"""
    # Создаем директорию, если не существует
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    
    # Сохраняем модель
    joblib.dump(model, model_path)
    logger.info(f"Model saved to {model_path}")
    
    # Сохраняем скалер
    if scaler is not None:
        joblib.dump(scaler, scaler_path)
        logger.info(f"Scaler saved to {scaler_path}")
    
    # Сохраняем метрики
    metrics_path = model_path.replace('.joblib', '_metrics.json')
    import json
    
    # Конвертируем numpy типы в Python типы
    def convert_numpy(obj):
        if isinstance(obj, np.ndarray):
            return obj.tolist()
        elif isinstance(obj, np.integer):
            return int(obj)
        elif isinstance(obj, np.floating):
            return float(obj)
        elif isinstance(obj, dict):
            return {k: convert_numpy(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [convert_numpy(item) for item in obj]
        else:
            return obj
    
    serializable_metrics = convert_numpy(metrics)
    
    with open(metrics_path, 'w') as f:
        json.dump(serializable_metrics, f, indent=2)
    
    logger.info(f"Metrics saved to {metrics_path}")
    
    return metrics_path


def plot_results(metrics: dict, output_dir: str):
    """Визуализация результатов"""
    os.makedirs(output_dir, exist_ok=True)
    
    # 1. Матрица ошибок
    plt.figure(figsize=(8, 6))
    cm = metrics['confusion_matrix']
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
    plt.title('Confusion Matrix')
    plt.ylabel('True Label')
    plt.xlabel('Predicted Label')
    plt.tight_layout()
    plt.savefig(os.path.join(output_dir, 'confusion_matrix.png'), dpi=150)
    plt.close()
    
    # 2. Важность признаков (если доступно)
    if 'feature_importances' in metrics:
        importances = metrics['feature_importances']
        if len(importances) > 0:
            plt.figure(figsize=(10, 6))
            indices = np.argsort(importances)[::-1][:20]  # Топ 20 признаков
            plt.title('Top 20 Feature Importances')
            plt.bar(range(len(indices)), importances[indices])
            plt.xticks(range(len(indices)), indices, rotation=45)
            plt.tight_layout()
            plt.savefig(os.path.join(output_dir, 'feature_importances.png'), dpi=150)
            plt.close()
    
    # 3. ROC Curve (можно добавить позже)
    logger.info(f"Plots saved to {output_dir}")


def main():
    """Основная функция"""
    parser = argparse.ArgumentParser(description='Train phishing detection model')
    parser.add_argument('--data', type=str, required=True, 
                       help='Path to dataset file (CSV or Parquet)')
    parser.add_argument('--model-output', type=str, default='./models/random_forest_model.joblib',
                       help='Path to save the trained model')
    parser.add_argument('--scaler-output', type=str, default='./models/feature_scaler.joblib',
                       help='Path to save the feature scaler')
    parser.add_argument('--test-size', type=float, default=0.2,
                       help='Test set size ratio')
    parser.add_argument('--n-estimators', type=int, default=100,
                       help='Number of trees in Random Forest')
    parser.add_argument('--max-depth', type=int, default=None,
                       help='Maximum depth of trees')
    parser.add_argument('--output-dir', type=str, default='./reports',
                       help='Directory for output plots and reports')
    
    args = parser.parse_args()
    
    # Логирование начала обучения
    model_logger.log_training_start(
        model_type="Random Forest",
        dataset_size=0  # Будет обновлено после загрузки
    )
    
    start_time = datetime.now()
    
    try:
        # 1. Загрузка данных
        df = load_dataset(args.data)
        
        # 2. Подготовка данных
        X, y = prepare_features(df)
        
        # 3. Разделение на train/test
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=args.test_size, random_state=42, stratify=y
        )
        
        logger.info(f"Train set: {X_train.shape[0]} samples")
        logger.info(f"Test set: {X_test.shape[0]} samples")
        
        # 4. Масштабирование признаков
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
        
        # 5. Обучение модели
        model = train_random_forest(
            X_train_scaled, y_train,
            n_estimators=args.n_estimators,
            max_depth=args.max_depth
        )
        
        # 6. Оценка модели
        metrics = evaluate_model(model, X_test_scaled, y_test, X_train_scaled, y_train)
        
        # 7. Логирование результатов
        logger.info(f"\nModel Evaluation Results:")
        logger.info(f"Accuracy: {metrics['accuracy']:.4f}")
        logger.info(f"F1 Score: {metrics['f1']:.4f}")
        logger.info(f"ROC-AUC: {metrics['roc_auc']:.4f}")
        
        if 'cv_accuracy_mean' in metrics:
            logger.info(f"CV Accuracy: {metrics['cv_accuracy_mean']:.4f} (±{metrics['cv_accuracy_std']:.4f})")
        
        # 8. Сохранение модели
        metrics_path = save_model(
            model, scaler,
            args.model_output,
            args.scaler_output,
            metrics
        )
        
        # 9. Визуализация
        plot_results(metrics, args.output_dir)
        
        # 10. Логирование завершения
        duration = (datetime.now() - start_time).total_seconds()
        model_logger.log_training_complete(
            model_type="Random Forest",
            metrics=metrics,
            duration=duration
        )
        
        logger.info(f"\nTraining completed in {duration:.2f} seconds")
        logger.info(f"Model saved to: {args.model_output}")
        logger.info(f"Metrics saved to: {metrics_path}")
        
        # Проверка требований к точности
        if metrics['accuracy'] >= 0.97 and metrics['f1'] >= 0.95 and metrics['roc_auc'] >= 0.98:
            logger.info("✅ Model meets all accuracy requirements!")
        else:
            logger.warning("⚠️  Model does not meet all accuracy requirements")
            
    except Exception as e:
        logger.error(f"Training failed: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()