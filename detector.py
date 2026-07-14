import os
import time
import sqlite3
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

DB_NAME = "alertas_seguridad.db"
CSV_FILE = "datos_sistema.csv"

def inicializar_base_datos():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS anomalías (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            paquetes_por_seg REAL,
            conexiones_syn REAL,
            logins_fallidos INTEGER,
            clasificacion TEXT
        )
    ''')
    conn.commit()
    return conn

def ejecutar_ia():
    if not os.path.exists(CSV_FILE):
        print(f"[!] Error: No se encuentra '{CSV_FILE}'. Corre primero extractor.py.")
        return
    
    # 1. Cargar datos
    df = pd.read_csv(CSV_FILE)
    if len(df) < 5:
        print("[!] No hay suficientes datos para entrenar el modelo. Captura más tráfico.")
        return

    tiempo_inicio = time.time()
    
    # 2. IA - Preprocesamiento y Entrenamiento
    X = df[['paquetes_por_seg', 'conexiones_syn_por_seg', 'logins_fallidos']]
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    # Isolation Forest: contamination=0.15 indica una tasa estimada de 15% de ataques
    modelo = IsolationForest(contamination=0.15, random_state=42)
    df['anomaly_score'] = modelo.fit_predict(X_scaled)
    df['Clasificacion'] = df['anomaly_score'].map({1: 'Normal', -1: 'ANOMALÍA DETECTADA'})
    
    tiempo_procesamiento = time.time() - tiempo_inicio
    
    # 3. Guardar eventos sospechosos en la Base de Datos SQLite
    conn = inicializar_base_datos()
    cursor = conn.cursor()
    conteo_anomalías = 0
    anomalias_df = df[df['Clasificacion'] == 'ANOMALÍA DETECTADA']
    
    for _, fila in anomalias_df.iterrows():
        timestamp_actual = time.strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute('''
            INSERT INTO anomalías (timestamp, paquetes_por_seg, conexiones_syn, logins_fallidos, clasificacion)
            VALUES (?, ?, ?, ?, ?)
        ''', (timestamp_actual, fila['paquetes_por_seg'], fila['conexiones_syn_por_seg'], fila['logins_fallidos'], fila['Clasificacion']))
        conteo_anomalías += 1
        
    conn.commit()
    conn.close()
    
    # 4. Desplegar métricas en la consola
    print("\n" + "="*50)
    print("           RESULTADOS Y MÉTRICAS DE DESEMPEÑO")
    print("="*50)
    print(f"[*] Tiempo total de análisis IA : {tiempo_procesamiento:.6f} segundos")
    print(f"[*] Registros de tiempo evaluados: {len(df)}")
    print(f"[*] Anomalías totales aisladas  : {conteo_anomalías}")
    print(f"[*] Eventos catalogados normales: {len(df) - conteo_anomalías}")
    print(f"[*] Tasa de actividad hostil    : {(conteo_anomalías / len(df)) * 100:.2f}%")
    print("="*50)
    
    if conteo_anomalías > 0:
        print("\nMuestra de Anomalías Registradas en Base de Datos:")
        print(anomalias_df[['paquetes_por_seg', 'conexiones_syn_por_seg', 'logins_fallidos', 'Clasificacion']].head(10).to_string())
    else:
        print("\n[+] Todo normal. No se detectaron desvíos significativos.")

if __name__ == "__main__":
    ejecutar_ia()