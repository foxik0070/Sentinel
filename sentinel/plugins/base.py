class BaseDetector:
    """
    Abstract base class for all plugins.
    Defines the standard interface expected by the plugin manager.
    """
    def __init__(self, name: str, config_params: dict = None):
        """
        Detector initialisation.
        
        Args:
            name (str): Plugin name (e.g. 'detector_icinga').
            config_params (dict): Parameters loaded from config.yaml.
        """
        self.name = name
        self.config_params = config_params or {}

    def process(self, lines: list, file_path: str):
        """
        Main processing method called by the Watcher/PluginManager.
        Must be implemented by a subclass.
        
        Args:
            lines (list): List of new lines read from the file.
            file_path (str): Absolute path to the watched file.
        """
        raise NotImplementedError(f"Plugin '{self.name}' does not implement process().")
