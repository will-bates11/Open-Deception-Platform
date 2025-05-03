import logging
import time
from honeypots.factory import HoneypotFactory

def setup_logging():
    """Setup logging configuration."""
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )

def main():
    """Main function to demonstrate honeypot usage."""
    setup_logging()
    logger = logging.getLogger(__name__)
    
    # Create honeypot factory
    factory = HoneypotFactory()
    
    # Create HTTP honeypot
    http_config = {
        'id': 'http1',
        'type': 'http',
        'port': 8081
    }
    http_honeypot = factory.create_honeypot(http_config)
    if http_honeypot:
        logger.info("Created HTTP honeypot")
    
    # Create FTP honeypot
    ftp_config = {
        'id': 'ftp1',
        'type': 'ftp',
        'port': 2121
    }
    ftp_honeypot = factory.create_honeypot(ftp_config)
    if ftp_honeypot:
        logger.info("Created FTP honeypot")
    
    # Create SSH honeypot
    ssh_config = {
        'id': 'ssh1',
        'type': 'ssh',
        'port': 2222
    }
    ssh_honeypot = factory.create_honeypot(ssh_config)
    if ssh_honeypot:
        logger.info("Created SSH honeypot")
    
    # Start all honeypots
    logger.info("Starting honeypots...")
    factory.start_honeypot('http1')
    factory.start_honeypot('ftp1')
    factory.start_honeypot('ssh1')
    
    try:
        # Keep the honeypots running for 5 minutes
        logger.info("Honeypots are running. Press Ctrl+C to stop.")
        time.sleep(300)
    except KeyboardInterrupt:
        logger.info("Stopping honeypots...")
    finally:
        # Stop all honeypots
        factory.stop_honeypot('http1')
        factory.stop_honeypot('ftp1')
        factory.stop_honeypot('ssh1')
        
        # Cleanup
        factory.cleanup()
        logger.info("All honeypots stopped and cleaned up")

if __name__ == '__main__':
    main() 