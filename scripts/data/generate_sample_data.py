"""Генерация тестовых данных для обучения модели"""

import pandas as pd
import numpy as np
from sklearn.datasets import make_classification
import argparse
import os


def generate_phishing_dataset(n_samples: int = 10000, n_features: int = 25) -> pd.DataFrame:
    """
    Генерация синтетического датасета для обнаружения фишинга
    
    Args:
        n_samples: Количество образцов
        n_features: Количество признаков
        
    Returns:
        DataFrame с признаками и метками
    """
    # Генерация признаков - ТОЛЬКО 2 КЛАССА
    X, y = make_classification(
        n_samples=n_samples,
        n_features=n_features,
        n_informative=15,
        n_redundant=5,
        n_clusters_per_class=2,
        n_classes=2,  # ТОЛЬКО 2 КЛАССА
        weights=[0.7, 0.3],  # 70% legitimate, 30% phishing
        flip_y=0.05,  # 5% шума
        random_state=42
    )
    
    # Создание DataFrame
    feature_names = [f'feature_{i}' for i in range(n_features)]
    df = pd.DataFrame(X, columns=feature_names)
    
    # Добавление целевой переменной
    df['is_phishing'] = y
    
    # Добавление некоторых реалистичных признаков
    df['url_length'] = np.random.randint(20, 200, n_samples)
    df['has_https'] = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
    df['num_params'] = np.random.poisson(2, n_samples)
    df['domain_length'] = np.random.randint(5, 50, n_samples)
    df['is_ip_address'] = np.random.choice([0, 1], n_samples, p=[0.95, 0.05])
    df['suspicious_keywords'] = np.random.poisson(0.5, n_samples)
    
    # Перемешиваем данные
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    return df


def save_dataset(df: pd.DataFrame, output_path: str):
    """Сохранение датасета"""
    # Создаем директорию, если не существует
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    # Сохраняем в CSV
    df.to_csv(output_path, index=False)
    print(f"Датасет сохранен в {output_path}")
    print(f"Размер: {df.shape[0]} строк, {df.shape[1]} столбцов")
    print(f"Распределение классов:")
    print(f"  Legitimate (0): {sum(df['is_phishing'] == 0)} ({sum(df['is_phishing'] == 0)/len(df)*100:.1f}%)")
    print(f"  Phishing (1): {sum(df['is_phishing'] == 1)} ({sum(df['is_phishing'] == 1)/len(df)*100:.1f}%)")


def main():
    parser = argparse.ArgumentParser(description='Генерация тестовых данных')
    parser.add_argument('--output', type=str, default='./data/phishing_dataset.csv',
                       help='Путь для сохранения датасета')
    parser.add_argument('--samples', type=int, default=10000,
                       help='Количество образцов')
    parser.add_argument('--features', type=int, default=25,
                       help='Количество признаков')
    
    args = parser.parse_args()
    
    print(f"Генерация датасета с {args.samples} образцами и {args.features} признаками...")
    
    df = generate_phishing_dataset(args.samples, args.features)
    save_dataset(df, args.output)
    
    # Также сохраняем описание признаков
    desc_path = args.output.replace('.csv', '_description.txt')
    with open(desc_path, 'w') as f:
        f.write("Описание признаков датасета:\n\n")
        for i, col in enumerate(df.columns):
            f.write(f"{i+1}. {col}\n")
            if col == 'is_phishing':
                f.write("   Целевая переменная: 0 - legitimate, 1 - phishing\n")
            elif col in ['url_length', 'domain_length', 'num_params', 'suspicious_keywords']:
                f.write(f"   Диапазон значений: {df[col].min()} - {df[col].max()}\n")
            elif col in ['has_https', 'is_ip_address']:
                f.write(f"   Бинарный признак: 0/1\n")
                f.write(f"   Распределение: {sum(df[col]==1)} единиц, {sum(df[col]==0)} нулей\n")
            f.write("\n")
    
    print(f"Описание признаков сохранено в {desc_path}")


if __name__ == '__main__':
    main()