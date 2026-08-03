import { Inter, JetBrains_Mono } from 'next/font/google'
import SessionProviderWrapper from '@/components/SessionProviderWrapper'
import { ThemeProvider } from '@/context/ThemeContext'
import './globals.css'

const inter = Inter({
  subsets: ['latin'],
  variable: '--font-inter',
  display: 'swap',
})

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-jetbrains',
  weight: ['400', '500'],
  display: 'swap',
})

export const metadata = {
  title: 'ReconAI — Bug Bounty Recon Tool',
  description: 'AI-powered bug bounty reconnaissance platform',
}

export default function RootLayout({ children }) {
  return (
    <html lang="en" data-theme="dark" className={`${inter.variable} ${jetbrainsMono.variable}`}>
      <body>
        <SessionProviderWrapper>
          <ThemeProvider>{children}</ThemeProvider>
        </SessionProviderWrapper>
      </body>
    </html>
  )
}
