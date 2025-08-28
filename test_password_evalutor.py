import unittest
from password_evaluator import evaluate_password, classify, has_sequence, has_repetition

class TestPasswordEvaluator(unittest.TestCase):
    def test_too_short(self):
        res = evaluate_password("Ab1!")
        self.assertFalse(res.is_valid)
        self.assertEqual(res.verdict, "Débil")
        self.assertLessEqual(res.score, 2)
        self.assertIn("La longitud es menor a 10.", res.issues)

    def test_missing_kinds(self):
        res = evaluate_password("abcdefghijkl")
        self.assertFalse(res.is_valid)
        self.assertIn("Faltan mayúsculas.", res.issues)
        self.assertIn("Faltan dígitos.", res.issues)
        self.assertIn("Faltan caracteres especiales.", res.issues)

    def test_common_password(self):
        res = evaluate_password("password")
        self.assertFalse(res.is_valid)
        self.assertIn("Aparece en listas comunes de contraseñas.", res.issues)

    def test_sequence_detection_ascii(self):
        self.assertTrue(has_sequence("xx1234yy"))
        self.assertTrue(has_sequence("abCDef"))
        self.assertFalse(has_sequence("x1a9Z"))

    def test_sequence_no_wrap(self):
        self.assertFalse(has_sequence("xx7890yy"))

    def test_sequence_unicode_safe(self):
        self.assertFalse(has_sequence("１２３４"))  # fullwidth
        self.assertFalse(has_sequence("ábcd"))

    def test_repetition_detection(self):
        self.assertTrue(has_repetition("aaa"))
        self.assertTrue(has_repetition("xxxyyy"))
        self.assertFalse(has_repetition("abca"))

    def test_strong_generated(self):
        res = evaluate_password("A1!bcdefghijk")
        self.assertTrue(res.score >= 4)

    def test_classify(self):
        self.assertEqual(classify(1), "Débil")
        self.assertEqual(classify(3), "Aceptable")
        self.assertEqual(classify(5), "Fuerte")
        self.assertEqual(classify(7), "Muy fuerte")

if __name__ == "__main__":
    unittest.main()

