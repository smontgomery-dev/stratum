# Moving visuals

What moves in the console, where it is chosen, and how it stays smooth.

| Where | What | Files |
|---|---|---|
| Sign-in page | A scene beside the form. Choose one under **Appearance › Sign-in scene**; it is saved in the browser. The pause button in the corner is saved too. On a phone the artwork stays still. | `scenes.js` |
| Loading | The layers of the logo draw themselves wherever a panel starts with "Loading" or "Reading" (`empty()` in `app.js`). | `motion.css` |
| Menu button | Three bars that become a cross on a phone and shorten when the menu beside the page is narrow. | `motion.css` |
| Network › Network diagram › **3D** | Devices, access points, links and traffic in three dimensions. Drag to turn, scroll to zoom, right-drag to move; click a device or a link for the same details as in the flat diagram. Clients, virtual machines, port names, discovered switches and the collection path are only in the flat diagram. | `diagram3d.js`, `vendor/three.js` |
| Overview › History › Interfaces › **Replay** | The busiest ports as bars that overtake each other, with play, pause, speed and a time slider. | `race.js` |

## Rules

- `prefers-reduced-motion` stops all of it: scenes show one still picture, the 3D diagram stands still until it is turned, and the replay starts paused.
- Nothing runs in a hidden tab or a part of the page that is not visible.
- State is never shown by motion or color alone. A link that is down is dashed and named, and a device with a problem carries the word.
- A scene and the 3D view measure their own frames. When these take too long they draw fewer points, not fewer frames.
- The flat diagram moves traffic on the 160 busiest directions at most (`TOPO_MOVING`), because the browser repaints every moving line. The legend says so.

## Three.js

`vendor/three.js` is three.js 0.188.0 (MIT) with OrbitControls, reduced to the classes that `diagram3d.js` uses and built as a plain script, so it also works when the console is opened from disk. The browser reads it from the Stratum server when 3D is first opened, never from the internet. To update it, in an empty folder:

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
