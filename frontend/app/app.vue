<script setup lang="ts">
const { mode } = useCrypticTheme()

useHead({
  htmlAttrs: {
    'data-kr-theme': () => mode.value,
    'data-cryptic-theme': () => mode.value,
  },
})
</script>

<template>
  <div>
    <NuxtLoadingIndicator color="#8CA9FF" :height="2" />
    <NuxtLayout>
      <NuxtPage />
    </NuxtLayout>
  </div>
</template>
