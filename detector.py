import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# 1. Cargar los datos generados
if not os.path.exists("datos_sistema.csv"):
    print("Error: No se encuentra el archivo datos_sistema.csv. Corre primero el extractor.")
    exit()

df = pd.read_csv("datos_sistema.csv")

# 2. Seleccionar las columnas que la IA va a analizar
X = df[['paquetes_por_seg', 'conexiones_syn_por_seg', 'logins_fallidos']]

# 3. Normalizar los datos para mejorar la precisión del algoritmo
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)

# 4. Configurar el modelo de Detección de Anomalías
# contamination=0.15 significa que estimamos que el 15% de nuestros datos capturados fueron ataques
model = IsolationForest(contamination=0.15, random_state=42)
df['score'] = model.fit_predict(X_scaled)

# El algoritmo marca con 1 lo Normal y con -1 las Anomalías
df['Clasificacion'] = df['score'].map({1: 'Normal', -1: 'ANOMALÍA DETECTADA'})

# 5. Mostrar resultados en pantalla
print("\n" + "="*50)
print("             REPORTE DE AUDITORÍA IA")
print("="*50)
print(df['Clasificacion'].value_counts())
print("-"*50)

# Mostrar específicamente cuáles fueron las anomalías detectadas y por qué
anomalias = df[df['Clasificacion'] == 'ANOMALÍA DETECTADA']
if not anomalias.empty:
    print("\nDetalle de los comportamientos anómalos identificados:")
    print(anomalias[['paquetes_por_seg', 'conexiones_syn_por_seg', 'logins_fallidos', 'Clasificacion']].to_string())
else:
    print("\nNo se detectaron comportamientos extraños en el tráfico.")