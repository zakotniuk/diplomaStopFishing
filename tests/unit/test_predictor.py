"""Тесты для ML предсказателя фишинга""""

import pytest
import numpy as np
from unittest.mock import Mock, patch, MagicMock
import joblib

from src.models.predictor import PhishingPredictor, predict_phishing


def test_predictor_initialization():
    """Тест инициализации предсказателя"""
    with patch('joblib.load') as mock_load:
        # Мокаем модель
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1', 'feature2', 'feature3'])
        mock_model.predict_proba.return_value = np.array([[0.3, 0.7]])
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        assert predictor is not None
        assert predictor.model is not None
        assert predictor.model_version == "1.0.0"
        assert len(predictor.feature_names) == 3


def test_predictor_with_scaler():
    """Тест инициализации предсказателя со скалером"""
    with patch('joblib.load') as mock_load:
        # Мокаем модель и скалер
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1', 'feature2'])
        mock_model.predict_proba.return_value = np.array([[0.4, 0.6]])
        
        mock_scaler = Mock()
        mock_scaler.transform.return_value = np.array([[0.5, 0.5]])
        
        # Настраиваем mock для загрузки разных файлов
        def load_side_effect(path):
            if 'model' in path:
                return mock_model
            elif 'scaler' in path:
                return mock_scaler
            else:
                raise FileNotFoundError
        
        mock_load.side_effect = load_side_effect
        
        predictor = PhishingPredictor("model.joblib", "scaler.joblib")
        
        assert predictor.model is not None
        assert predictor.scaler is not None
        assert predictor.feature_names == ['feature1', 'feature2']


def test_prepare_features():
    """Тест подготовки признаков"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['url_length', 'has_https', 'num_params'])
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        # Тестовые признаки
        features = {
            'url_length': 100,
            'has_https': 1,
            'num_params': 3,
            'extra_feature': 5  # Дополнительный признак, которого нет в модели
        }
        
        feature_vector = predictor._prepare_features(features)
        
        assert isinstance(feature_vector, np.ndarray)
        assert len(feature_vector) == 3
        assert feature_vector[0] == 100.0  # url_length
        assert feature_vector[1] == 1.0    # has_https
        assert feature_vector[2] == 3.0    # num_params


def test_prepare_features_missing():
    """Тест подготовки признаков с отсутствующими значениями"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1', 'feature2', 'feature3'])
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        # Признаки отсутствуют
        features = {'feature1': 10}
        
        feature_vector = predictor._prepare_features(features)
        
        assert feature_vector[0] == 10.0  # feature1
        assert feature_vector[1] == 0.0   # feature2 (default)
        assert feature_vector[2] == 0.0   # feature3 (default)


def test_predict_with_probability():
    """Тест предсказания с вероятностью"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1'])
        mock_model.predict_proba.return_value = np.array([[0.2, 0.8]])  # 80% phishing
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        features = {'feature1': 10}
        prediction = predictor.predict(features)
        
        assert prediction['is_phishing'] == True  # > 0.5
        assert prediction['probability'] == 0.8
        assert 0 <= prediction['confidence'] <= 1
        assert 'explanations' in prediction
        assert 'model_version' in prediction
        assert 'timestamp' in prediction


def test_predict_without_probability():
    """Тест предсказания без вероятности (модель без predict_proba)"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1'])
        mock_model.predict.return_value = np.array([1])  # phishing
        # Убираем predict_proba
        del mock_model.predict_proba
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        features = {'feature1': 10}
        prediction = predictor.predict(features)
        
        assert prediction['is_phishing'] == True
        assert prediction['probability'] == 1.0  # Так как predict вернул 1


def test_predict_with_scaler():
    """Тест предсказания со скалером"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1'])
        mock_model.predict_proba.return_value = np.array([[0.3, 0.7]])
        
        mock_scaler = Mock()
        mock_scaler.transform.return_value = np.array([[0.5]])
        
        def load_side_effect(path):
            if 'model' in path:
                return mock_model
            elif 'scaler' in path:
                return mock_scaler
        
        mock_load.side_effect = load_side_effect
        
        predictor = PhishingPredictor("model.joblib", "scaler.joblib")
        
        features = {'feature1': 10}
        prediction = predictor.predict(features)
        
        # Проверяем, что скалер был вызван
        mock_scaler.transform.assert_called_once()
        assert prediction['is_phishing'] == True


def test_generate_heuristic_explanations():
    """Тест генерации эвристических объяснений"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1'])
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        # Признаки, которые должны генерировать объяснения
        features = {
            'is_ip_address': 1,
            'suspicious_tld': 1,
            'is_new_domain': 1,
            'suspicious_keywords': 3,
            'hex_url': 0,
            'has_subdomain': 0
        }
        
        explanations = predictor._generate_heuristic_explanations(features)
        
        assert len(explanations) > 0
        assert len(explanations) <= 5  # Ограничение на количество объяснений
        
        for explanation in explanations:
            assert 'feature' in explanation
            assert 'value' in explanation
            assert 'description' in explanation
            assert 'risk_level' in explanation
            assert explanation['risk_level'] in ['high', 'medium', 'low']


def test_check_model_health():
    """Тест проверки здоровья модели"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1', 'feature2'])
        mock_model.predict_proba.return_value = np.array([[0.5, 0.5]])
        mock_model.n_estimators = 100
        mock_model.max_depth = 10
        mock_model.feature_importances_ = np.array([0.6, 0.4])
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        health = predictor.check_model_health()
        
        assert health['loaded'] == True
        assert health['model_type'] == 'Mock'
        assert health['feature_count'] == 2
        assert health['version'] == "1.0.0"
        assert 'prediction_test' in health


def test_get_model_info():
    """Тест получения информации о модели"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1', 'feature2'])
        mock_model.n_estimators = 100
        mock_model.max_depth = 10
        mock_model.feature_importances_ = np.array([0.6, 0.4])
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        info = predictor.get_model_info()
        
        assert info['version'] == "1.0.0"
        assert info['path'] == "dummy_model.joblib"
        assert info['type'] == 'Mock'
        assert info['features'] == 2
        assert info['n_estimators'] == 100
        assert info['max_depth'] == 10
        assert info['feature_importance_available'] == True
        assert 'last_loaded' in info


def test_predict_phishing_function():
    """Тест функции быстрого предсказания"""
    with patch('src.models.predictor.PhishingPredictor') as MockPredictor:
        mock_predictor = Mock()
        mock_predictor.predict.return_value = {
            'is_phishing': False,
            'probability': 0.3,
            'confidence': 0.7
        }
        MockPredictor.return_value = mock_predictor
        
        features = {'url_length': 100}
        result = predict_phishing(features, "model.joblib")
        
        assert result['is_phishing'] == False
        assert result['probability'] == 0.3
        MockPredictor.assert_called_once_with("model.joblib")


def test_error_handling_in_predict():
    """Тест обработки ошибок в предсказании"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_model.feature_names_in_ = np.array(['feature1'])
        mock_model.predict_proba.side_effect = Exception("Test error")
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        features = {'feature1': 10}
        prediction = predictor.predict(features)
        
        # При ошибке должно возвращаться безопасное предсказание
        assert prediction['is_phishing'] == False
        assert 'error' in prediction
        assert prediction['probability'] == 0.1  # Default safe value


def test_feature_description():
    """Тест получения описаний признаков"""
    with patch('joblib.load') as mock_load:
        mock_model = Mock()
        mock_load.return_value = mock_model
        
        predictor = PhishingPredictor("dummy_model.joblib")
        
        # Тест известных признаков
        assert predictor._get_feature_description('url_length') == "Длина URL"
        assert predictor._get_feature_description('has_https') == "Наличие HTTPS"
        assert predictor._get_feature_description('is_ip_address') == "IP адрес вместо домена"
        
        # Тест неизвестного признака
        assert predictor._get_feature_description('unknown_feature') == "Признак: unknown_feature"


if __name__ == '__main__':
    pytest.main([__file__, '-v'])