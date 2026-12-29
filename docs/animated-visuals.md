# Moving visuals

What moves in the console, where it is chosen, and how it stays smooth.

| Where | What | Files |
|---|---|---|
| Sign-in page | A background beside the form. The first choice is Layers, calm lines that a client can see. The playful scenes are only there for who chooses them under **Appearance › Sign-in background**; the choice is saved in the browser. The pause button in the corner is saved too. On a phone the artwork stays still. | `scenes.js` |
| Loading | The layers of the logo draw themselves wherever a panel starts with "Loading" or "Reading" (`empty()` in `app.js`). | `motion.css` |
| Buttons | Main buttons lift a little under the pointer, and most buttons give way when pressed. While its request runs a button shows a spinner, and after a confirmed save a check. | `press` in `app.js`, `motion.css` |
| Checkboxes and switches | A checkbox draws its check from left to right. What turns something on or off (`enabled`, `data-write`, `data-feed` and so on, listed in `motion.css`) is a switch with a spring. | `motion.css` |
| Cards | With a mouse, a soft light on the border follows the pointer, also on the cards beside it. A card with a colored edge keeps its edge. | end of `press` in `app.js`, `.lit` in `motion.css` |
| Menu button | Three bars that become a cross on a phone and shorten when the menu beside the page is narrow. | `motion.css` |
| Network › Network diagram › **3D** | Devices, access points, links and traffic in three dimensions. Drag to turn, scroll to zoom, right-drag to move; click a device or a link for the same details as in the flat diagram. Clients, virtual machines, port names, discovered switches and the collection path are only in the flat diagram. | `diagram3d.js`, `vendor/three.js` |
| Overview › History › Interfaces › **Replay** | The busiest ports as bars that overtake each other, with play, pause, speed and a time slider. | `race.js` |

## Rules

- `prefers-reduced-motion` stops all of it: scenes show one still picture, the 3D diagram stands still until it is turned, and the replay starts paused.
- Nothing runs in a hidden tab or a part of the page that is not visible.
- State is never shown by motion or color alone. A link that is down is dashed and named, and a device with a problem carries the word.
- Everything measures its own frames and gets simpler when they come too slowly. The goal is 60 frames per second and never less than 30.
  - A scene draws fewer points.
  - The 3D diagram lowers its sharpness, the number of moving points and the number of names, in the steps of `EASE`. A failed device and a link that is down always keep their names. If the last step stays under 30 for about 3.5 seconds, the flat diagram comes back with a message. Without a graphics card a large site starts at a simpler step.
  - The flat diagram moves traffic on the 160 busiest directions at most, and on fewer in the steps of `TOPO_MOVING`, because the browser repaints every moving line. The legend says so.
- A button shows a check only when the server confirmed a save. Never after a failure, for work that was only queued (`waits()`), or for a label that is not in `SAVED`. Add a label there only if the answer of the server means that everything is done.
- A checkbox that saves at once pulses while the server works, and goes back if the server refuses.
- A button that deletes, stops or disconnects something keeps still: no lift, no spinner, no check. Give it the class `danger`, or a label that `REMOVES` knows.

## Three.js

`vendor/three.js` is three.js 0.188.0 (MIT) with OrbitControls, reduced to the classes that `diagram3d.js` uses and built as a plain script, so it also works when the console is opened from disk. The browser reads it from Stratum Core when 3D is first opened, never from the internet. To update it, in an empty folder:

```sh
npm install three@<version> esbuild
cat > entry.js <<'END'
export {WebGLRenderer,Scene,PerspectiveCamera,Color,Vector2,Vector3,Matrix4,Group,LineSegments,Line,BoxGeometry,CylinderGeometry,SphereGeometry,EdgesGeometry,Quaternion,BufferGeometry,Float32BufferAttribute,MeshLambertMaterial,MeshBasicMaterial,LineBasicMaterial,LineDashedMaterial,InstancedMesh,HemisphereLight,DirectionalLight,Raycaster} from 'three';
export {OrbitControls} from 'three/examples/jsm/controls/OrbitControls.js';
END
npx esbuild entry.js --bundle --minify --format=iife --global-name=THREE --legal-comments=none --target=es2020 --outfile=three.js
```

Keep the first comment line of the file and `vendor/three-LICENSE.txt` up to date.

## Check

`node tests/motion.cjs` walks through the scenes, the 3D diagram, the menu button and reduced motion in the offline demo.
