Perfecto 👍
Aquí tienes un README.md claro, usable y bien explicado, listo para pegarlo en tu repo. Está pensado para que cualquier dev lo entienda, incluso si nunca ha tocado esteganografía.

⸻


# 📘 Steg-Book — Esteganografía con Password en Node.js

Este proyecto permite **ocultar texto de gran tamaño (incluso libros completos)** dentro de una imagen usando **esteganografía por píxeles (LSB)** y **cifrado fuerte con password (AES-256-GCM)**.

El mensaje **no se guarda en headers ni metadata**:  
👉 se inserta **directamente en los píxeles de la imagen**, modificando solo el bit menos significativo de los canales RGB.

---

## 🧠 ¿Qué hace exactamente?

- Oculta texto (UTF-8 o bytes) dentro de una imagen PNG
- Usa **password** para cifrar el contenido
- Soporta **textos muy grandes** (hasta ~540 KB en una imagen 1200×1200)
- Recupera el texto **solo con el password correcto**
- Detecta corrupción o password incorrecto automáticamente

---

## 🔐 Seguridad

- Cifrado: **AES-256-GCM**
- Derivación de clave: **scrypt**
- Incluye:
  - autenticación (TAG)
  - validación de longitud
  - detección de datos corruptos

Si el password es incorrecto → **el descifrado falla**.

---

## 📦 Requisitos

- Node.js 18+
- NPM

Dependencias:
```bash
npm install sharp

```
⸻

📐 Capacidad aproximada

Para una imagen 1200 × 1200:
	•	Píxeles: 1,440,000
	•	Capacidad real: ~540 KB
	•	Suficiente para:
	•	artículos largos
	•	capítulos
	•	libros cortos completos

⚠️ La salida debe ser PNG.
JPEG rompe los bits por la compresión.

⸻

🚀 Uso

1️⃣ Ocultar un libro (desde archivo)

```bash
node steg-book.js encode portada.jpg salida.png \
  --password "MiClaveSecreta" \
  --message-file "./libro.txt" 
  ```

✔ El sistema valida antes de cifrar que el texto quepa en la imagen.

⸻

2️⃣ Ocultar texto corto (inline)

```bash
node steg-book.js encode foto.jpg salida.png \
  --password "MiClaveSecreta" \
  --message "Este mensaje vive dentro de la imagen"

  ```


⸻

3️⃣ Recuperar el texto oculto

Mostrarlo en consola:
```bash
node steg-book.js decode salida.png --password "MiClaveSecreta"
```

Guardar a archivo:

``` bash
node steg-book.js decode salida.png \
  --password "MiClaveSecreta" \
  --out "./libro-recuperado.txt"
  ```


⸻

🧩 ¿Cómo funciona por dentro?
	1.	El texto se convierte a bytes
	2.	Se cifra con AES-256-GCM usando el password
	3.	Se construye un payload con:
	•	firma (MAGIC)
	•	longitud original
	•	salt, iv y tag
	4.	El payload se convierte a bits
	5.	Cada bit se guarda en el LSB de:
	•	canal R
	•	canal G
	•	canal B
	6.	El ojo humano no percibe el cambio

Para decodificar:
	•	se leen los bits
	•	se reconstruyen los bytes
	•	se descifra con el password
	•	se valida integridad

⸻

❌ Qué NO hacer
	•	❌ Guardar como JPG
	•	❌ Reescalar la imagen
	•	❌ Aplicar filtros
	•	❌ Enviarla por WhatsApp / Instagram / Facebook (recomprimen)

⸻

🧪 Casos de uso
	•	Mensajes privados camuflados
	•	Literatura cifrada
	•	Archivos confidenciales ocultos
	•	Arte conceptual / criptografía visual
	•	Pruebas educativas de esteganografía

⸻

🛠 Estructura del proyecto

.
├─ steg-pass.js        # versión corta (mensajes pequeños)
├─ steg-book.js        # versión para textos grandes / libros
├─ README.md
└─ examples/


⸻

📜 Disclaimer

Este proyecto es educativo y experimental.
No sustituye sistemas de seguridad profesionales ni debe usarse para actividades ilegales.

⸻

✨ Idea final

La imagen parece normal.
El mensaje está ahí.
Solo quien tiene la clave… puede leerlo.

