import streamlit as st
from google import genai
from google.genai import types
import os
import glob
import time
import shutil
import re
import datetime
import requests
import base64

st.set_page_config(
    page_title="TFM - Auditor SAST con IA",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# INICIALIZACIÓN DE MEMORIA
if "escaneo_completado" not in st.session_state:
    st.session_state.escaneo_completado = False
if "resultados_ia" not in st.session_state:
    st.session_state.resultados_ia = []
if "mensajes_chat" not in st.session_state:
    st.session_state.mensajes_chat = [
        {"role": "assistant", "content": "¡Hola! Soy tu Asistente IA. Puedes preguntarme qué archivos hay en el proyecto, dudas sobre código o pedirme que analice un archivo concreto escribiendo: **'Analiza el archivo nombre.php'**."}
    ]

st.title("TFM: Auditoría SAST")
st.markdown("**Trabajo de Fin de Máster** - Gestor de vulnerabilidades SAST con Inteligencia Artificial Generativa")
st.divider()

# Panel de Control
st.sidebar.header("Panel de Control")

api_key = st.sidebar.text_input("API Key Google Gemini:", type="password")

st.sidebar.subheader("Entorno de Trabajo")
# AÑADIDO: Ahora pide la ruta de la carpeta de tu ordenador
ruta_proyecto = st.sidebar.text_input("Ruta de la carpeta a auditar:", value="./codigo_fuente_app")

st.sidebar.subheader("Opciones de Escaneo")
modo_escaneo = st.sidebar.radio(
    "Selecciona el alcance global:",
    ("DEMO RÁPIDA (Solo 2 archivos para prueba)", "AUDITORÍA COMPLETA (Toda la App)"),
    index=1
)

st.sidebar.subheader("Lenguajes a Analizar")
lenguajes_seleccionados = st.sidebar.multiselect(
    "Extensiones soportadas:",
    [".php", ".py", ".js", ".html", ".sql", ".java"],
    default=[".php"] 
)

# Seccion De GitHub
st.sidebar.divider()
st.sidebar.subheader("Integración GitHub (Colocar antes de hacer Pull Request)")
github_repo = st.sidebar.text_input("Repositorio (ej: usuario/repo):")
github_token = st.sidebar.text_input("GitHub Token (PAT):", type="password")

st.sidebar.divider()
st.sidebar.subheader("Visualización del Asistente")
modo_layout_chat = st.sidebar.radio(
    "Posición del Asistente IA:",
    ("Columna Derecha", "Pantalla Completa", "Oculto"),
    index=0
)


# --- AGENTES DE IA (MULTI-AGENTE) ---
def analizar_con_ia(codigo, extension, client):
    filtro_seguridad = [
        types.SafetySetting(
            category=types.HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT,
            threshold=types.HarmBlockThreshold.BLOCK_NONE
        )
    ]

    # Agente 1: El Detective (Auditor SAST)
    prompt_analista = f"""
    Analiza este código {extension}.
    
    INSTRUCCIONES ESTRICTAS:
    1. Si es inmune o usa consultas preparadas/validaciones robustas, responde EXACTAMENTE y SOLO: SEGURO
    2. Si es VULNERABLE, genera este reporte técnico corporativo (SIN ESCRIBIR EL PARCHE):
    
    **VULNERABILIDAD:** <Código CWE y Nombre Oficial>
    **SEVERIDAD:** <Nivel de riesgo y estimación CVSS>
    **IMPACTO DE NEGOCIO:** <Explicación formal>
    **RAZONAMIENTO (Chain of Thought):** <Análisis paso a paso del flujo de datos>

    --- EJEMPLO IDEAL DE RESPUESTA ---
    **VULNERABILIDAD:** CWE-89: Improper Neutralization ('SQL Injection')
    **SEVERIDAD:** CRÍTICA (CVSS v3.1: 9.8)
    **IMPACTO DE NEGOCIO:** Riesgo de exfiltración de PII y compromiso total de la base de datos.
    **RAZONAMIENTO (Chain of Thought):** El input ingresado se concatena directamente en la variable SQL sin ser saneado, permitiendo inyectar sentencias arbitrarias.
    -----------------------------------
    
    CÓDIGO A ANALIZAR:
    ```
    {codigo}
    ```
    """
    
    config_analista = types.GenerateContentConfig(
        system_instruction="Eres un Auditor de Seguridad Web Senior (SAST). Tu única tarea es encontrar vulnerabilidades y reportarlas formalmente con CWE y CVSS. Nunca escribes código de solución.",
        temperature=0.0,
        safety_settings=filtro_seguridad
    )

    diagnostico = ""
    for intento in range(3):
        try:
            res_det = client.models.generate_content(model='gemini-2.5-flash', contents=prompt_analista, config=config_analista)
            diagnostico = res_det.text.strip()
            break
        except Exception as e:
            if "429" in str(e).lower() or "quota" in str(e).lower():
                time.sleep(3)
                continue
            return f"ERRORRRRRRRRRRRRR_TECNICO_ANALISTA: {str(e)}"

    if not diagnostico or "SEGURO" in diagnostico[:15].upper():
        return "SEGURO"

    # Agente 2: El Desarrollador DevSecOps
    prompt_programador = f"""
    El equipo de auditoría ha detectado un fallo en el código original.
    
    --- INFORME DEL AUDITOR ---
    {diagnostico}
    ---------------------------
    
    CÓDIGO ORIGINAL:
    ```
    {codigo}
    ```
    
    Tu única misión es aplicar la remediación. 
    Responde EXACTAMENTE y ÚNICAMENTE con esta estructura integrando el diagnóstico inicial:
    
    {diagnostico}
    
    **SOLUCIÓN AL CÓDIGO:**
    ```
    <código COMPLETO, parcheado y seguro. Si es SQLi, usa Prepared Statements.>
    ```
    """

    config_programador = types.GenerateContentConfig(
        system_instruction="Eres un Desarrollador DevSecOps Senior. Tu única tarea es escribir el código que soluciona el reporte de auditoría. Eres determinista y no explicas nada, solo devuelves el formato exigido.",
        temperature=0.0,
        safety_settings=filtro_seguridad
    )

    parche = ""
    for intento in range(3):
        try:
            res_prog = client.models.generate_content(model='gemini-2.5-flash', contents=prompt_programador, config=config_programador)
            parche = res_prog.text.strip()
            break
        except Exception as e:
            if "429" in str(e).lower() or "quota" in str(e).lower():
                time.sleep(3)
                continue
            return f"ERROR_TECNICO_PROGRAMADOR: {str(e)}"

    if parche:
        return parche
    else:
        return f"{diagnostico}\n\n**ERROR:** El Agente Desarrollador falló al generar el código."


# OPERACIONES LOCALES 
def extraer_codigo_limpio(texto_ia):
    matches = re.findall(r'```[a-zA-Z]*\n(.*?)\n```', texto_ia, re.DOTALL | re.IGNORECASE)
    if matches:
        return matches[-1]
    return None

def aplicar_parche_local(archivo_local, codigo_limpio):
    try:
        # Copia de seguridad antes de machacar el archivo
        shutil.copy(archivo_local, archivo_local + ".bak")
        with open(archivo_local, "w", encoding="utf-8") as f:
            f.write(codigo_limpio)
        return True
    except Exception as e:
        return False

# PR GITHUB
def crear_pr_github(repo, token, filepath, nuevo_codigo, vuln_nombre):
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json"
    }
    base_url = f"https://api.github.com/repos/{repo}"

    # Limpiamos la ruta local para que quede bien en el repositorio
    ruta_repo = filepath.replace("\\", "/") 
    if "codigo_fuente_app/" in ruta_repo:
        ruta_repo = ruta_repo.split("codigo_fuente_app/")[-1]
    elif "./" in ruta_repo:
        ruta_repo = ruta_repo.replace("./", "")
        
    try:
        res = requests.get(base_url, headers=headers)
        if res.status_code != 200: 
            return False, "Error al conectar con el repositorio. Verifica tu Token y nombre de Repo."
        default_branch = res.json().get("default_branch", "main")

        res = requests.get(f"{base_url}/git/refs/heads/{default_branch}", headers=headers)
        if res.status_code != 200: 
            return False, f"Error al leer la rama {default_branch}."
        sha_base = res.json()["object"]["sha"]

        tiempo_actual = str(int(time.time()))
        nombre_vuln_limpio = re.sub(r'[^a-zA-Z0-9]', '', vuln_nombre).lower()[:10]
        nueva_rama = f"secfix-{nombre_vuln_limpio}-{tiempo_actual}"
        
        res = requests.post(f"{base_url}/git/refs", headers=headers, json={
            "ref": f"refs/heads/{nueva_rama}",
            "sha": sha_base
        })
        if res.status_code != 201: 
            return False, "Error al crear la nueva rama en GitHub."

        res = requests.get(f"{base_url}/contents/{ruta_repo}?ref={nueva_rama}", headers=headers)
        sha_archivo = res.json()["sha"] if res.status_code == 200 else None

        contenido_base64 = base64.b64encode(nuevo_codigo.encode('utf-8')).decode('utf-8')
        payload_update = {
            "message": f"Parche SAST automatizado: Fix {vuln_nombre}",
            "content": contenido_base64,
            "branch": nueva_rama
        }
        if sha_archivo:
            payload_update["sha"] = sha_archivo

        res = requests.put(f"{base_url}/contents/{ruta_repo}", headers=headers, json=payload_update)
        if res.status_code not in [200, 201]: 
            return False, f"Error al subir el código: {res.text}"

        cuerpo_pr = f"""
## Gestor de Vulnerabilidad IA (SAST)

Se ha detectado una vulnerabilidad en este archivo durante la auditoría del código.

- **Vulnerabilidad Detectada:** {vuln_nombre}
- **Archivo Afectado:** `{ruta_repo}`
- **Motor de Análisis:** Google Gemini (Arquitectura Multi-Agente)

**Acción Requerida:** Por favor, revise el código corregido provisto antes de hacer Merge a la rama principal.
"""
        payload_pr = {
            "title": f"Seguridad: Parche para {vuln_nombre} en {os.path.basename(ruta_repo)}",
            "body": cuerpo_pr,
            "head": nueva_rama,
            "base": default_branch
        }
        res = requests.post(f"{base_url}/pulls", headers=headers, json=payload_pr)
        if res.status_code == 201:
            return True, res.json()["html_url"]
        else:
            return False, f"Error al crear el Pull Request: {res.text}"

    except Exception as e:
        return False, f"Excepción técnica: {str(e)}"


# REPORTE GENERAL
def generar_informe_markdown(resultados, modo):
    fecha_actual = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    total_archivos = len(resultados)
    archivos_seguros = [r for r in resultados if "SEGURO" in r["resultado"][:20]]
    archivos_vuln = [r for r in resultados if "SEGURO" not in r["resultado"][:20] and "ERROR" not in r["resultado"]]
    
    md = f"# Informe de Auditoría de Seguridad Global (Pentesting Automatizado)\n\n"
    md += f"**Fecha de generación:** {fecha_actual}\n"
    md += f"**Alcance del escaneo:** {modo}\n"
    md += f"**Archivos escaneados:** {total_archivos}\n\n"
    md += "---\n\n"
    md += "## 1. Objetivos y Alcance\nEl objetivo de la presente auditoría de código blanco (SAST) es medir el riesgo real al que está expuesta la red corporativa/aplicación objetivo.\n\n"
    md += f"## 2. Resumen Ejecutivo\nSe procesaron {total_archivos} activos. **{len(archivos_seguros)}** son seguros. Se han detectado vulnerabilidades en **{len(archivos_vuln)}** archivos.\n\n"
    md += "## 3. Conclusiones\nLa postura de seguridad muestra brechas en la validación de entrada. La auto-remediación propuesta por la IA ha demostrado ser efectiva.\n\n"
    md += "## 4. Detalle de las Pruebas\n"
    for item in archivos_vuln:
        md += f"### Archivo analizado: `{item['nombre']}`\n{item['resultado']}\n\n---\n\n"
    md += "## 5. Recomendaciones Generales\n1. Segmentación y Control de Accesos.\n2. Cifrado de Comunicaciones.\n3. Defensa en Profundidad (WAF).\n\n"
    return md

# REPORTE INDIVIDUAL
def generar_informe_individual(item, modo):
    fecha_actual = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    nombre = item["nombre"]
    res = item["resultado"]
    md = f"# Ficha de Vulnerabilidad: `{nombre}`\n\n**Fecha:** {fecha_actual}\n**Alcance:** {modo}\n\n---\n\n"
    md += f"## 1. Resumen\nVulnerabilidad detectada en `{nombre}`. Requiere revisión inmediata.\n\n"
    md += f"## 2. Detalle Técnico\n{res}\n\n---\n\n"
    md += "## 3. Recomendaciones\nRevisar el código corregido provisto e integrarlo en el repositorio principal.\n"
    return md


# DASHBOARD
def mostrar_dashboard():
    if not st.session_state.escaneo_completado and len(st.session_state.resultados_ia) == 0:
        st.info("ℹ️ Esperando a iniciar el análisis general o un análisis individual. Los resultados aparecerán aquí.")
        return

    st.subheader("📊 Resultados de la Auditoría")
    
    col1, col2 = st.columns(2)
    count_v = sum(1 for item in st.session_state.resultados_ia if "SEGURO" not in item["resultado"][:20] and "ERROR" not in item["resultado"])
    count_s = sum(1 for item in st.session_state.resultados_ia if "SEGURO" in item["resultado"][:20])
    
    col1.metric("Vulnerables", count_v, delta="Detectado", delta_color="inverse")
    col2.metric("Seguros", count_s)

    for i, item in enumerate(st.session_state.resultados_ia):
        nombre = item["nombre"]
        res = item["resultado"]
        archivo = item["archivo"]
        
        if "SEGURO" in res[:20]:
            continue 
        elif "ERROR" in res:
            st.error(f"Fallo en {nombre}: {res}")
        else:
            with st.expander(f"🚨 {nombre} - VULNERABLE", expanded=True):
                st.info(f"⚠️ **Acciones para {nombre}:**")
                
                col_btn1, col_btn2, col_btn3 = st.columns(3)
                
                with col_btn1:
                    if st.button(f"Aplicar Parche Local", key=f"btn_local_{i}_{nombre}", use_container_width=True):
                        codigo_limpio = extraer_codigo_limpio(res)
                        if codigo_limpio:
                            exito = aplicar_parche_local(archivo, codigo_limpio)
                            if exito:
                                st.success(f"✅ ¡Archivo sobrescrito y parcheado en tu disco!")
                            else:
                                st.error("❌ Error de permisos al guardar.")
                        else:
                            st.error("❌ No se pudo extraer el código.")
                            
                with col_btn2:
                    if st.button(f"Crear PR (GitHub)", key=f"btn_git_{i}_{nombre}", use_container_width=True):
                        if not github_repo or not github_token:
                            st.warning("⚠️ Rellena el Repo y el Token de GitHub en la barra lateral.")
                        else:
                            codigo_limpio = extraer_codigo_limpio(res)
                            if codigo_limpio:
                                with st.spinner("Conectando con GitHub..."):
                                    vuln_match = re.search(r'\*\*VULNERABILIDAD:\*\*\s*(.+)', res)
                                    vuln_name = vuln_match.group(1).strip() if vuln_match else "Vulnerabilidad Desconocida"
                                    
                                    exito_pr, mensaje_pr = crear_pr_github(github_repo, github_token, archivo, codigo_limpio, vuln_name)
                                    if exito_pr:
                                        st.success(f"✅ ¡Pull Request Creado!")
                                        st.markdown(f"[Haz clic aquí para ver el PR en GitHub]({mensaje_pr})")
                                    else:
                                        st.error(mensaje_pr)
                            else:
                                st.error("❌ No hay código limpio para enviar.")

                with col_btn3:
                    informe_individual = generar_informe_individual(item, modo_escaneo)
                    st.download_button(
                        label=f"📄 Ficha Técnica",
                        data=informe_individual,
                        file_name=f"Vulnerabilidad_{nombre}.md",
                        mime="text/markdown",
                        key=f"btn_descarga_{i}_{nombre}",
                        use_container_width=True
                    )
                st.divider()
                st.markdown(res)

    if len(st.session_state.resultados_ia) > 0:
        st.divider()
        st.subheader("📄 Reporte Genérico")
        informe_global_md = generar_informe_markdown(st.session_state.resultados_ia, modo_escaneo)
        st.download_button(
            label="📥 Descargar Informe Completo (.md)",
            data=informe_global_md,
            file_name=f"Informe_Auditoria_Global.md",
            mime="text/markdown",
            type="primary"
        )


# CHAT IA
def mostrar_chat():
    st.subheader("💬 Asistente")
    chat_container = st.container(height=600)
    
    with chat_container:
        for mensaje in st.session_state.mensajes_chat:
            with st.chat_message(mensaje["role"]):
                st.markdown(mensaje["content"])
                
    if prompt_usuario := st.chat_input("Ej: Analiza index.php o explícame la inyección"):
        if not api_key:
            st.error("Introduce la API Key de Gemini en el menú lateral.")
            return
            
        st.session_state.mensajes_chat.append({"role": "user", "content": prompt_usuario})
        with chat_container:
            with st.chat_message("user"):
                st.markdown(prompt_usuario)
        
        client_chat = genai.Client(api_key=api_key)
        match_analisis = re.search(r'(?i)analiza.*?([a-zA-Z0-9_\-\.]+\.[a-zA-Z0-9]+)', prompt_usuario)
        
        with chat_container:
            with st.chat_message("assistant"):
                if match_analisis:
                    archivo_a_buscar = match_analisis.group(1)
                    # Búsqueda adaptada a la ruta local definida por el usuario
                    archivos_encontrados = glob.glob(f"{ruta_proyecto}/**/{archivo_a_buscar}", recursive=True)
                    
                    if archivos_encontrados:
                        ruta = archivos_encontrados[0]
                        _, ext = os.path.splitext(archivo_a_buscar)
                        
                        with open(ruta, "r", encoding="utf-8", errors="ignore") as f:
                            codigo = f.read()
                            
                        with st.spinner(f"Auditando `{archivo_a_buscar}` en local..."):
                            respuesta = analizar_con_ia(codigo, ext, client_chat)
                            
                            st.session_state.resultados_ia = [r for r in st.session_state.resultados_ia if r["nombre"] != archivo_a_buscar]
                            st.session_state.resultados_ia.append({
                                "archivo": ruta,
                                "nombre": archivo_a_buscar,
                                "resultado": respuesta
                            })
                            
                        respuesta_chat = f"**Análisis completado para `{archivo_a_buscar}`:**\n\nEn el panel izquierdo aparecerá la vulnerabilidad encontrada."
                        st.markdown(respuesta_chat)
                        st.session_state.mensajes_chat.append({"role": "assistant", "content": respuesta_chat})
                        st.rerun()
                    else:
                        msg_err = f"❌ No he podido encontrar `{archivo_a_buscar}` en la carpeta de origen."
                        st.markdown(msg_err)
                        st.session_state.mensajes_chat.append({"role": "assistant", "content": msg_err})
                else:
                    with st.spinner("Procesando consulta..."):
                        lista_archivos_reales = glob.glob(f"{ruta_proyecto}/**/*.*", recursive=True)
                        nombres_archivos = [os.path.basename(f) for f in lista_archivos_reales if os.path.isfile(f)]
                        archivos_str = ", ".join(set(nombres_archivos)) if nombres_archivos else "La carpeta está vacía."

                        contexto_auditorias = "\n".join([f"Archivo: {r['nombre']}\nDiagnóstico:\n{r['resultado'][:400]}" for r in st.session_state.resultados_ia])
                        
                        prompt_enriquecido = f"""
                        Eres un Auditor de Seguridad Web Senior (SAST), que ayuda a comprender mejor como se ha llevado a cabo la auditoria.
                        
                        SISTEMA DE ARCHIVOS LOCAL (Archivos reales):
                        {archivos_str}
                        
                        CONTEXTO ACTUAL:
                        {contexto_auditorias}
                        
                        PREGUNTA DEL USUARIO: 
                        {prompt_usuario}
                        
                        INSTRUCCIONES:
                        1. Si preguntan qué archivos hay, lee ÚNICAMENTE la lista de arriba.
                        2. NUNCA inventes nombres de archivos.
                        3. Si el archivo analizado es SEGURO responde solo diciendo que **No se ha encontrado ninguna vulnerabilidad este archivo es ''SEGURO''** 
                        """
                        
                        config_chat = types.GenerateContentConfig(
                            temperature=0.2, 
                            safety_settings=[
                                types.SafetySetting(
                                    category=types.HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT,
                                    threshold=types.HarmBlockThreshold.BLOCK_NONE
                                )
                            ]
                        )
                        
                        for intento in range(3):
                            try:
                                response_chat = client_chat.models.generate_content(
                                    model='gemini-2.5-flash',
                                    contents=prompt_enriquecido,
                                    config=config_chat
                                )
                                st.markdown(response_chat.text)
                                st.session_state.mensajes_chat.append({"role": "assistant", "content": response_chat.text})
                                break
                            except Exception as e:
                                if "429" in str(e).lower() or "quota" in str(e).lower():
                                    time.sleep(2)
                                    continue
                                else:
                                    st.error(f"Error de red: {e}")
                                    break


# ANALISIS DE LA APLICACION VULNERABLE
if st.button("INICIAR ANÁLISIS GENERAL", type="primary", use_container_width=True):
    if not api_key:
        st.error("❌ Falta la API Key en el menú lateral.")
    elif not os.path.exists(ruta_proyecto):
        st.error(f"❌ La ruta del directorio '{ruta_proyecto}' no existe en tu ordenador. Comprueba la ruta en la barra lateral.")
    else:
        client = genai.Client(api_key=api_key)
        st.session_state.resultados_ia = []
        st.session_state.escaneo_completado = False

        with st.status("🔄 Ejecutando Auditoría Local Multi-Agente...", expanded=True) as status:
            archivos = []
            if not lenguajes_seleccionados:
                st.stop()
                
            # Escaneo recursivo dentro de la carpeta local 
            for ext in lenguajes_seleccionados:
                 archivos.extend(glob.glob(f"{ruta_proyecto}/**/*{ext}", recursive=True))
                 archivos.extend(glob.glob(f"{ruta_proyecto}/*{ext}", recursive=True))
                 
            archivos = list(set(archivos))
            if not archivos:
                status.update(label="❌ No se encontraron archivos", state="error")
                st.warning("La carpeta está vacía o no tiene archivos con las extensiones seleccionadas.")
                st.stop()

            # Lógica adaptada para una demo rápida sin colapsar tu cuota
            if "RÁPIDA" in modo_escaneo:
                archivos = archivos[:2]

            bar = st.progress(0)

            for i, archivo in enumerate(archivos):
                nombre = os.path.basename(archivo)
                _, extension = os.path.splitext(nombre) 
                
                try:
                    with open(archivo, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()

                    if len(content) > 10: 
                        res = analizar_con_ia(content, extension, client)
                        st.session_state.resultados_ia.append({
                            "archivo": archivo,
                            "nombre": nombre,
                            "resultado": res
                        })
                except Exception as e:
                    st.error(f"No se pudo leer {nombre}: {e}")

                bar.progress((i + 1) / len(archivos))
                time.sleep(1) # Pausa por Rate Limit de la API de Google

            st.session_state.escaneo_completado = True
            st.session_state.mensajes_chat.append({"role": "assistant", "content": "¡He finalizado el análisis! Ahora puedes aplicar parches localmente o enviar un PR a GitHub."})
            status.update(label="✅ Auditoría Finalizada", state="complete")

st.divider()

# POSICIONAMIENTO DEL CHAT
if modo_layout_chat == "Columna Derecha":
    col_main, col_chat = st.columns([6, 4])
    with col_main:
        mostrar_dashboard()
    with col_chat:
        mostrar_chat()
elif modo_layout_chat == "Pantalla Completa":
    mostrar_chat()
else:
    mostrar_dashboard()