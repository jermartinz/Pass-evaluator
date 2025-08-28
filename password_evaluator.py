import re
import secrets
import string
from dataclasses import dataclass
from typing import List, Dict

# Conjuntos de caracteres para chequeos O(1) promedio
LOWER = set(string.ascii_lowercase)
UPPER = set(string.ascii_uppercase)
DIGITS = set(string.digits)
SPECIAL = set("!@#$%^&*()-_=+[]{};:,.?/\\|`~'\"")

# Lista corta de passwords 'comunes'
COMMON_PASSWORDS = {
    "123456", "123456789", "password", "qwerty", "111111", "123123", "abc123",
    "password1", "admin", "hola123", "iloveyou", "welcome", "dragon", "monkey"
}

@dataclass
class EvalResult:
    # Estructura para devolver el resultado de la evaluacion
    is_valid: bool
    score: int
    verdict: str
    issues: List[str]
    suggestions: List[str]

def has_sequence(pwd: str, length: int = 4) -> bool:
    """
    Detecta secuencias ascendentes estrictas de tamano 'length' sin wrap-around.
    Considera solo ASCII: 'abcd', '1234'. No considera 'yzab' ni '7890'.
    Ignora letras/digitos no ASCII para evitar errores y falsos positivos.
    """
    if len(pwd) < length:
        return False

    # Trabajamos en minusculas para letras y dejamos los demas chars igual
    s = ''.join(ch.lower() for ch in pwd)

    # Recorremos ventanas contiguas de longitud 'length'
    for i in range(len(s) - length + 1):
        chunk = s[i:i + length]

        # Caso solo digitos ASCII
        if all(c in string.digits for c in chunk):
            # Verificar ascenso estricto sin wrap: cada char siguiente es +1 en codigo
            if all(ord(chunk[j + 1]) == ord(chunk[j]) + 1 for j in range(length - 1)):
                return True

        # Caso solo letras ASCII
        elif all(c in string.ascii_lowercase for c in chunk):
            if all(ord(chunk[j + 1]) == ord(chunk[j]) + 1 for j in range(length - 1)):
                return True

        # Mezclas o caracteres no ASCII no cuentan como secuencia
        else:
            continue

    return False

def has_repetition(pwd: str, count: int = 3) -> bool:
    """
    Detecta repeticiones del mismo caracter al menos 'count' veces seguidas.
    Ejemplos positivos: 'aaa', 'xxxx', '1111'
    """
    # Regex: (.) captura un caracter y \1{count-1,} repite el mismo caracter varias veces
    return re.search(r'(.)\1{' + str(count-1) + r',}', pwd) is not None

def mask(pwd: str) -> str:
    """
    Enmascara la contraseña para no exponerla completa en pantalla.
    Muestra solo los ultimos 2 caracteres cuando el largo lo permite.
    """
    if len(pwd) <= 2:
        return '*' * len(pwd)
    return '*' * (len(pwd)-2) + pwd[-2:]

def evaluate_password(pwd: str) -> EvalResult:
    """
    Aplica todas las reglas y devuelve el puntaje, veredicto,
    problemas detectados y sugerencias.
    """
    issues: List[str] = []
    suggestions: List[str] = []
    score = 0

    # Paso 1: evaluar longitud
    length = len(pwd)
    if length >= 12:
        score += 2  # longitud buena
    elif length >= 10:
        score += 1  # longitud aceptable pero mejorable
        issues.append("La longitud es menor a 12; se recomienda 12 o más.")
        suggestions.append("Aumentar la longitud a 12 o más caracteres.")
    else:
        # sin puntos por ser corta
        issues.append("La longitud es menor a 10.")
        suggestions.append("Usar al menos 10 caracteres (ideal 12+).")

    # Paso 2: tipos de caracteres presentes
    has_lower = any(c in LOWER for c in pwd)
    has_upper = any(c in UPPER for c in pwd)
    has_digit = any(c in DIGITS for c in pwd)
    has_special = any(c in SPECIAL for c in pwd)

    # Por cada tipo presente sumamos 1 punto; si falta, anotamos issue y sugerencia
    for flag, name in [(has_lower, "minúsculas"),
                       (has_upper, "mayúsculas"),
                       (has_digit, "dígitos"),
                       (has_special, "caracteres especiales")]:
        if flag:
            score += 1
        else:
            issues.append(f"Faltan {name}.")
            suggestions.append(f"Incluir {name}.")

    # Paso 3: penalizaciones por debilidades estructurales
    # 3.1 password comun
    if pwd.lower() in COMMON_PASSWORDS:
        score -= 2
        issues.append("Aparece en listas comunes de contraseñas.")
        suggestions.append("Evitar contraseñas comunes y fácilmente adivinables.")

    # 3.2 secuencias obvias (con funcion corregida)
    if has_sequence(pwd):
        score -= 1
        issues.append("Contiene secuencias predecibles (por ejemplo 1234 o abcd).")
        suggestions.append("Evitar secuencias obvias; mezclar letras, números y símbolos.")

    # 3.3 repeticiones de caracteres
    if has_repetition(pwd):
        score -= 1
        issues.append("Contiene repeticiones de caracteres.")
        suggestions.append("Evitar repetir el mismo carácter muchas veces.")

    # Paso 4: normalizar el puntaje al rango 0..7
    score = max(0, min(score, 7))

    # Paso 5: clasificacion segun puntaje
    if length < 10:
        verdict = "Débil"
        is_valid = False
        score = min(score, 2)
    elif score <= 2:
        verdict = "Débil"
        is_valid = False
    elif score <= 4:
        verdict = "Aceptable"
        is_valid = (length >= 10) and has_lower and has_upper and has_digit
    elif score <= 6:
        verdict = "Fuerte"
        is_valid = True
    else:
        verdict = "Muy fuerte"
        is_valid = True
    # Paso 6: quitar sugerencias duplicadas manteniendo orden
    seen = set()
    dedup_suggestions = []
    for s in suggestions:
        if s not in seen:
            dedup_suggestions.append(s)
            seen.add(s)

    return EvalResult(
        is_valid=is_valid,
        score=score,
        verdict=verdict,
        issues=issues,
        suggestions=dedup_suggestions
    )

def classify(score: int) -> str:
    """
    Utilidad para mapear puntaje a etiqueta de clasificacion.
    """
    if score <= 2:
        return "Débil"
    if score <= 4:
        return "Aceptable"
    if score <= 6:
        return "Fuerte"
    return "Muy fuerte"

def generate_password(length: int = 14) -> str:
    """
    Genera una contraseña sugerida que cumpla variedad basica de caracteres.

    """
    if length < 12:
        length = 12  # minimo razonable para el ejemplo

    # Forzamos al menos un caracter de cada tipo basico
    choices = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*()-_=+[]{};:,.?/\\|`~'\""),
    ]
    allchars = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?/\\|`~'\""

    # Completamos hasta la longitud solicitada
    while len(choices) < length:
        choices.append(secrets.choice(allchars))

    # Mezclamos para evitar patrones obvios (por ejemplo siempre empezar con minuscula)
    secrets.SystemRandom().shuffle(choices)
    return ''.join(choices)

def main():
    """
    Menu interactivo simple para ejecutar desde la terminal.
    Mantiene un historial de evaluaciones en memoria.
    """
    history: List[Dict[str, str]] = []

    while True:
        print("\nEvaluador de contraseñas")
        print("1) Evaluar una contraseña")
        print("2) Generar una contraseña sugerida")
        print("3) Ver historial de evaluaciones")
        print("4) Salir")
        opt = input("Seleccione una opción: ").strip()

        if opt == "1":
            # Opcion: evaluar password ingresada
            pwd = input("Ingrese la contraseña a evaluar: ")
            result = evaluate_password(pwd)

            # Mostramos un resumen sin exponer la password completa
            print(f"Contraseña: {mask(pwd)}")
            print(f"Puntaje: {result.score} / 7")
            print(f"Clasificación: {result.verdict}")
            print(f"Validez: {'Válida' if result.is_valid else 'No válida'}")

            if result.issues:
                print("Observaciones:")
                for i, it in enumerate(result.issues, 1):
                    print(f"  {i}. {it}")

            if result.suggestions:
                print("Sugerencias:")
                for i, s in enumerate(result.suggestions, 1):
                    print(f"  {i}. {s}")

            # Guardamos en el historial un registro minimo
            history.append({
                "mask": mask(pwd),
                "score": str(result.score),
                "verdict": result.verdict
            })

        elif opt == "2":
            # Opcion: generar password sugerida y evaluar
            try:
                n = int(input("Longitud deseada (12 o más, recomendado 14-16): "))
            except ValueError:
                n = 14  # valor por defecto si el usuario ingresa algo no numerico

            suggestion = generate_password(n)
            eval_sug = evaluate_password(suggestion)
            print(f"Sugerida: {suggestion}")
            print(f"Puntaje: {eval_sug.score} / 7")
            print(f"Clasificación: {eval_sug.verdict}")

        elif opt == "3":
            # Opcion: mostrar historial simple de la sesion
            if not history:
                print("No hay evaluaciones registradas.")
            else:
                print("Historial:")
                print("No.  Contraseña     Puntaje  Clasificación")
                for i, rec in enumerate(history, 1):
                    print(f"{i:<4} {rec['mask']:<13} {rec['score'] + '/7':<8} {rec['verdict']}")

        elif opt == "4":
            # Salir del programa
            print("Fin del programa.")
            break

        else:
            # Manejo de opcion invalida
            print("Opción no válida. Intente otra vez.")

if __name__ == "__main__":
    main()
