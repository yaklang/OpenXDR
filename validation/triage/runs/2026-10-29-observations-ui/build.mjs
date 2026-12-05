import {build} from '/path/to/OpenXDR/web/node_modules/vite/dist/node/index.js';
await build({root:'/path/to/OpenXDR/web',build:{outDir:'/tmp/openxdr-observations-ui/dist',emptyOutDir:true,rollupOptions:{input:'/path/to/OpenXDR/web/.triage-acceptance/index.html'}}});
